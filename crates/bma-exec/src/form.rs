//! A sealed credential form at call time (plan 104 slice 27), shared by the native executor and
//! the WebAssembly core.
//!
//! The item holds several sealed fields and the rules that place them; the connection row holds
//! the form's plain values (`connection.fields`). In step order:
//!
//! 1. [`admit_plain`], right after the item is opened: a plain value is accepted only for a field
//!    the sealed form lists and does not force to be secret. So the app cannot hand in a value
//!    under a sealed field's name, nor keep a password on its row.
//! 2. [`fill`], after the sealed binding admitted the URL: a `{{name}}` of a sealed field (or of
//!    a one-time code) anywhere but the exact position a rule fills refuses the call
//!    (`X_SECRET_REFERENCE_INVALID`, with the allowed positions and never the agent's text), and
//!    a `{{name}}` of a plain field is replaced wherever it stands. The scope, the binding, the
//!    canonical request and the gate then judge the filled request.
//! 3. [`form_call`]: every plain field a rule reads or a placeholder was filled with goes into
//!    the canonical request by name and value, with the item version the rules are read from, so
//!    an approval covers what the rules will write. A sealed field is never among them.
//! 4. The rules themselves run in the broker, on every hop, after the binding admitted that hop
//!    (`bma_broker::InjectPlan`, `Call::plan`).

use std::collections::{BTreeMap, BTreeSet};

use bma_broker::inject_plan::{RequestBody, RequestParts};
use bma_broker::placeholder::{check_placeholders, fill_agent_placeholders};
use bma_broker::{BoundUrl, Limits, Refusal};
use bma_canon::{FormCall, MAX_FIELDS, is_field_value};
use bma_resolve::{Resolved, ResolvedForm};
use bma_types::Code;
use bytes::Bytes;
use zeroize::Zeroizing;

use crate::call_build::Draft;

/// Judges the connection row's plain values against what was resolved: added to a sealed form
/// ([`admit_plain`]), and refused beside anything else, which has no field to hold them.
///
/// # Errors
///
/// [`admit_plain`]'s; `X_SECRET_BINDING_MISMATCH` for values beside a single sealed value;
/// `X_BROKER_REQUEST_INVALID` for values on a connection without a secret.
pub fn admit_row(
    resolved: Option<&mut Resolved>,
    plain: &BTreeMap<String, String>,
) -> Result<(), Refusal> {
    match resolved.map(|resolved| &mut resolved.form) {
        Some(Some(form)) => admit_plain(form, plain),
        _ if plain.is_empty() => Ok(()),
        Some(None) => Err(Code::SecretBindingMismatch.into()),
        None => Err(Refusal::from(Code::BrokerRequestInvalid).with_cause("connection.fields")),
    }
}

/// Adds the connection row's plain values to the fields of `form`.
///
/// # Errors
///
/// `X_SECRET_BINDING_MISMATCH` for a value under a name the sealed form does not list as a plain
/// field (a sealed field, a field forced to be secret, an unknown name), with `meta.field` when
/// the name is one the form knows; `X_BROKER_REQUEST_INVALID` for too many values, one too long,
/// or one with a control character ([`bma_canon::is_field_value`]).
pub fn admit_plain(
    form: &mut ResolvedForm,
    plain: &BTreeMap<String, String>,
) -> Result<(), Refusal> {
    if plain.len() > MAX_FIELDS || !plain.values().all(|value| is_field_value(value)) {
        return Err(Refusal::from(Code::BrokerRequestInvalid).with_cause("connection.fields"));
    }
    for (name, value) in plain {
        if !form.plain_names.iter().any(|listed| listed == name) {
            let refusal = Refusal::from(Code::SecretBindingMismatch);
            // Only a name the sealed form itself holds is echoed.
            return Err(match form.fields.sealed(name) {
                Some(_) => refusal.with_meta("field", name.as_str()),
                None => refusal,
            });
        }
        form.fields.insert_agent(name, value.clone())?;
    }
    Ok(())
}

/// Checks the placeholders of `draft` and fills the plain ones: the filled request (the same
/// origin, method and header names) and the names that were filled. A request without a plain
/// placeholder comes back byte for byte.
///
/// # Errors
///
/// `X_SECRET_REFERENCE_INVALID` for a sealed field's placeholder outside its rule's position
/// (`meta.field`, `meta.at`, `meta.allowed`); `X_HOST_URL_INVALID` when a filled value makes the
/// URL unreadable; `X_HOST_RESPONSE_TOO_LARGE` when the filled text passes the body cap.
pub fn fill(
    form: &ResolvedForm,
    draft: Draft,
    limits: &Limits,
) -> Result<(Draft, BTreeSet<String>), Refusal> {
    let content_type = draft
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.clone())
        .unwrap_or_default();
    let sent = (!draft.body.is_empty()).then(|| RequestBody {
        content_type,
        bytes: Zeroizing::new(draft.body.to_vec()),
    });
    let headers = draft.headers.clone();
    let mut parts = RequestParts::new(draft.method.clone(), &draft.url, headers, sent);
    check_placeholders(&parts, &form.rules, &form.fields)?;
    let filled = fill_agent_placeholders(&mut parts, &form.fields, limits)?;
    if filled.is_empty() {
        return Ok((draft, filled));
    }
    let url = format!(
        "https://{}{}",
        draft.url.authority(),
        parts.target().as_str()
    );
    let headers = parts.headers().iter();
    let draft = Draft {
        method: draft.method,
        url: BoundUrl::parse(&url)?,
        headers: headers
            .map(|(name, value)| (name.clone(), value.to_string()))
            .collect(),
        body: match parts.take_body() {
            Some(written) => Bytes::copy_from_slice(&written.bytes),
            None => draft.body,
        },
    };
    Ok((draft, filled))
}

/// What a call through `resolved` adds to its canonical request, or `None` when it is no sealed
/// form: the item version the rules are read from, and by name every plain field the call uses,
/// which is each one a rule reads and each one in `filled` (the placeholders replaced). One
/// function for every kind and every executor. A plain field that is not in it reaches nothing:
/// the rules read no other, and no placeholder of it was in the request.
///
/// # Errors
///
/// `X_SECRET_FORMAT_UNSUPPORTED` for a rule whose template does not parse.
pub fn form_call(
    resolved: &Resolved,
    filled: BTreeSet<String>,
) -> Result<Option<FormCall>, Refusal> {
    let Some(form) = &resolved.form else {
        return Ok(None);
    };
    let mut names = filled;
    for rule in &form.rules {
        names.extend(rule.reads()?);
    }
    // A sealed field and a one-time-code variable have no plain value: they drop out here.
    let used = names.into_iter().filter_map(|name| {
        let value = form.fields.agent(&name)?.to_owned();
        Some((name, value))
    });
    Ok(Some(FormCall {
        item: resolved.item_id.to_string(),
        version: resolved.version,
        fields: used.collect(),
    }))
}

#[cfg(test)]
mod tests {
    use bma_broker::SecretBytes;
    use bma_broker::inject_plan::Fields;

    use super::*;

    /// A form with one sealed field and one listed plain field. The value is plain words.
    fn form() -> ResolvedForm {
        let mut fields = Fields::new();
        let value = ["plain", "words", "only"].join("-").into_bytes();
        fields
            .insert_sealed("api_key", SecretBytes::new(value))
            .unwrap();
        let rules = serde_json::from_str(
            r#"[{"kind":"header","name":"x-api-key","template":"{{api_key}}"}]"#,
        )
        .unwrap();
        ResolvedForm {
            fields,
            rules,
            plain_names: vec!["account".to_owned()],
        }
    }

    fn row(name: &str) -> BTreeMap<String, String> {
        BTreeMap::from([(name.to_owned(), "acme".to_owned())])
    }

    #[test]
    fn a_plain_value_is_taken_for_a_listed_field_only() {
        let mut taken = form();
        assert!(admit_plain(&mut taken, &row("account")).is_ok());
        assert_eq!(taken.fields.agent("account"), Some("acme"));
        for name in ["api_key", "password", "anything"] {
            let refused = admit_plain(&mut form(), &row(name)).unwrap_err();
            assert_eq!(refused.code, Code::SecretBindingMismatch, "{name}");
        }
        // Too long, and control characters: a NUL ends a database login's user name early, and
        // what follows it is read as the next field of the login.
        for value in [
            "x".repeat(bma_canon::MAX_FIELD_VALUE + 1),
            "app\0other_db\0".to_owned(),
            "line\nbreak".to_owned(),
            "c1\u{85}".to_owned(),
        ] {
            let bad = BTreeMap::from([("account".to_owned(), value)]);
            let refused = admit_plain(&mut form(), &bad).unwrap_err();
            assert_eq!(refused.code, Code::BrokerRequestInvalid);
        }
    }

    fn draft(url: &str, headers: Vec<(String, String)>, body: &'static [u8]) -> Draft {
        Draft {
            method: http::Method::POST,
            url: BoundUrl::parse(url).unwrap(),
            headers,
            body: Bytes::from_static(body),
        }
    }

    #[test]
    fn a_request_without_a_plain_placeholder_comes_back_byte_for_byte() {
        let mut taken = form();
        admit_plain(&mut taken, &row("account")).unwrap();
        let url = "https://api.example.com/v1/items?";
        let headers = vec![("X-Note".to_owned(), "as sent".to_owned())];
        let sent = draft(url, headers.clone(), b"{\"a\": 1}");
        let (same, filled) = fill(&taken, sent, &Limits::default()).unwrap();
        assert!(filled.is_empty());
        assert_eq!(
            (same.url.as_str(), &same.headers, &*same.body),
            (url, &headers, &b"{\"a\": 1}"[..])
        );
    }

    #[test]
    fn a_plain_placeholder_is_filled_and_a_sealed_one_refuses() {
        let mut taken = form();
        admit_plain(&mut taken, &row("account")).unwrap();
        let url = "https://api.example.com:8443/orgs/{{account}}?q={{account}}";
        let (sent, filled) = fill(&taken, draft(url, Vec::new(), b""), &Limits::default()).unwrap();
        assert_eq!(
            sent.url.as_str(),
            "https://api.example.com:8443/orgs/acme?q=acme"
        );
        assert_eq!(filled, BTreeSet::from(["account".to_owned()]));
        let leak = draft("https://api.example.com/orgs/{{api_key}}", Vec::new(), b"");
        let refused = fill(&taken, leak, &Limits::default()).err().unwrap();
        assert_eq!(refused.code, Code::SecretReferenceInvalid);
        assert!(
            refused
                .meta
                .iter()
                .any(|(name, value)| *name == "allowed" && value == "header:x-api-key")
        );
    }
}
