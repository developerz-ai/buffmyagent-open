//! The multi-field plaintext of a sealed credential form (plan 104 slice 27): the sealed values
//! by field name, the form's fields as the page showed them, the inject rules and the setup
//! request the entry answers.
//!
//! ```text
//! "fields":  { "api_key": "<base64url>", … }        only the fields that are sealed
//! "form":    [ { "label": "API key", "name": "api_key", "type": "token" }, … ]
//! "inject":  [ rule, … ]                             `inject_rules`
//! "request": null | "<setup request id>"
//! ```
//!
//! `form` lists every field of the form that holds a value, sealed or not, sorted by name. It is
//! what lets the sidecar apply the forced-secret rule when an entry is sealed
//! ([`super::form_check`]), and at call time a plain value is accepted only for a listed field
//! that is not among `fields` (`bma-exec`).

use std::collections::BTreeMap;
use std::fmt;

use bma_canon::Json;
pub use bma_canon::{MAX_FIELD_NAME, MAX_FIELDS, is_field_name};
use bma_types::Code;

use super::field_type::FieldType;
use super::forced::{Forced, forced_by_name, names_key_id};
use super::form_check::check_sealing;
use super::inject_rules::InjectRules;
use super::json::{members, object, string, text};
use super::names::segment;
use crate::b64;
use crate::plain::SecretValue;

/// The longest label, in characters.
pub const MAX_LABEL_CHARS: usize = 80;
/// The shortest sealed value of a form, in bytes. An agent can post every short value to a host
/// that echoes it and see which one comes back redacted, so a shorter one is refused, not sealed.
pub const MIN_FORM_VALUE: usize = 8;

/// One field of the form, as the page showed it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormField {
    /// `[a-z][a-z0-9_]{0,31}`: what `{{name}}` references.
    pub name: String,
    /// The label the person read.
    pub label: String,
    /// The type.
    pub kind: FieldType,
}

impl FormField {
    /// Why the field must be sealed, or `None` when it need not be: a value that is picked,
    /// not typed, holds no secret whatever the field is called.
    #[must_use]
    pub fn forced(&self) -> Option<Forced> {
        if self.kind.is_secret() {
            return Some(Forced::Type);
        }
        if self.kind.is_picked() {
            return None;
        }
        forced_by_name(&self.name, &self.label).then_some(Forced::Name)
    }

    /// Whether the field holds the id of a key, as the person who typed it read: a `username`
    /// by the label of one ([`names_key_id`]). It is sealed like any other field with a secret
    /// word, and is the one kind of sealed value a presigned link may show.
    #[must_use]
    pub fn is_key_id(&self) -> bool {
        self.kind == FieldType::Username && names_key_id(&self.name, &self.label)
    }
}

/// The sealed fields of one item with its form and rules. Holds secrets: each value is zeroized
/// on drop, there is no `Clone`, and `Debug` prints names only.
pub struct SealedFields {
    values: BTreeMap<String, SecretValue>,
    form: Vec<FormField>,
    /// Where each field goes at call time.
    pub rules: InjectRules,
    /// The setup request the entry answers, or `None`.
    pub request: Option<String>,
}

impl fmt::Debug for SealedFields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedFields")
            .field("sealed", &self.names())
            .field("form", &self.form)
            .field("rules", &self.rules.0.len())
            .finish_non_exhaustive()
    }
}

impl SealedFields {
    /// The fields of a new entry. `form` is sorted here.
    ///
    /// # Errors
    ///
    /// `X_SECRET_VALUE_INVALID` when [`check`] or [`check_sealing`] refuses them.
    pub fn new(
        values: Vec<(String, SecretValue)>,
        mut form: Vec<FormField>,
        rules: InjectRules,
        request: Option<String>,
    ) -> Result<Self, Code> {
        let count = values.len();
        let values: BTreeMap<String, SecretValue> = values.into_iter().collect();
        if values.len() != count {
            return Err(Code::SecretValueInvalid);
        }
        form.sort_by(|a, b| a.name.cmp(&b.name));
        let fields = Self {
            values,
            form,
            rules,
            request,
        };
        check(&fields)?;
        check_sealing(&fields).map(|()| fields)
    }

    /// The sealed field names, sorted: the envelope's `field_names`.
    #[must_use]
    pub fn names(&self) -> Vec<String> {
        self.values.keys().cloned().collect()
    }

    /// The sealed value of `name`.
    #[must_use]
    pub fn value(&self, name: &str) -> Option<&SecretValue> {
        self.values.get(name)
    }

    /// Every sealed value, by name.
    pub fn values(&self) -> impl Iterator<Item = (&str, &SecretValue)> {
        self.values
            .iter()
            .map(|(name, value)| (name.as_str(), value))
    }

    /// The form's fields, sorted by name.
    #[must_use]
    pub fn form(&self) -> &[FormField] {
        &self.form
    }

    /// The form's field called `name`.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&FormField> {
        self.form.iter().find(|field| field.name == name)
    }

    /// The parts, moved out: the resolver hands the values to the broker without a copy.
    #[must_use]
    pub fn into_parts(self) -> (BTreeMap<String, SecretValue>, Vec<FormField>, InjectRules) {
        (self.values, self.form, self.rules)
    }

    /// `fields` with the values of `more` added: step 18's carry. `more` lists the raised fields
    /// and no other, each a plain field of this form with the same label and type. Its rules and
    /// request are the caller's to judge.
    pub(crate) fn merged(self, more: Self) -> Result<Self, Code> {
        let raised = |field: &FormField| {
            more.values.contains_key(&field.name)
                && !self.values.contains_key(&field.name)
                && self.field(&field.name) == Some(field)
        };
        if !more.form.iter().all(raised) {
            return Err(Code::SecretValueInvalid);
        }
        let mut values = self.values;
        values.extend(more.values);
        let fields = Self {
            values,
            form: self.form,
            rules: self.rules,
            request: more.request,
        };
        check(&fields).map(|()| fields)
    }

    /// The `fields` and `form` members. The caller scrubs the tree it puts them in.
    pub(crate) fn to_json(&self) -> (Json, Json) {
        let sealed = self.values.iter().map(|(name, value)| {
            let encoded = std::mem::take(&mut *b64::encode(value.expose()));
            (name.clone(), Json::String(encoded))
        });
        let form = self.form.iter().map(|field| {
            object(vec![
                ("label", text(&field.label)),
                ("name", text(&field.name)),
                ("type", text(field.kind.as_str())),
            ])
        });
        (Json::Object(sealed.collect()), Json::Array(form.collect()))
    }

    /// Reads the four members. A value under 4 bytes or a broken rule is
    /// `X_SECRET_VALUE_INVALID`; any other misreading `X_SECRET_FORMAT_UNSUPPORTED`.
    pub(crate) fn read(
        fields: &Json,
        form: &Json,
        inject: &Json,
        request: &Json,
    ) -> Result<Self, Code> {
        let refused = Code::SecretFormatUnsupported;
        let (Json::Object(sealed), Json::Array(listed)) = (fields, form) else {
            return Err(refused);
        };
        let mut values = BTreeMap::new();
        for (name, value) in sealed {
            let Json::String(encoded) = value else {
                return Err(refused);
            };
            let value = SecretValue::new(b64::decode(encoded).ok_or(refused)?)?;
            values.insert(name.clone(), value);
        }
        let field = |json: &Json| {
            let m = members(json, &["label", "name", "type"])?;
            let kind = FieldType::parse(&string(m[2])?)?;
            Some(FormField {
                name: string(m[1])?,
                label: string(m[0])?,
                kind,
            })
        };
        let form: Option<Vec<FormField>> = listed.iter().map(field).collect();
        let request = match request {
            Json::Null => None,
            other => Some(string(other).ok_or(refused)?),
        };
        let fields = Self {
            values,
            form: form.ok_or(refused)?,
            rules: InjectRules::from_json(inject).ok_or(refused)?,
            request,
        };
        check(&fields).map(|()| fields)
    }
}

/// The rules of a fields plaintext, applied when an entry is built and wherever one is opened:
///
/// - 1 to [`MAX_FIELDS`] form fields, names unique and sorted, labels at most
///   [`MAX_LABEL_CHARS`] characters;
/// - every sealed field is a form field, and at least one field is sealed;
/// - a sealed value has at least [`MIN_FORM_VALUE`] bytes;
/// - a sealed value spans lines only for `multiline_secret` and `key_file`, and all of them
///   together fit the longest single value;
/// - `request` is one path segment.
///
/// What a label may hold and which fields must be sealed is asked when an entry is sealed, not
/// here ([`check_sealing`]).
///
/// # Errors
///
/// `X_SECRET_VALUE_INVALID`.
pub fn check(fields: &SealedFields) -> Result<(), Code> {
    let form = &fields.form;
    let shaped = (1..=MAX_FIELDS).contains(&form.len())
        && form.windows(2).all(|pair| pair[0].name < pair[1].name)
        && form.iter().all(|field| {
            is_field_name(&field.name) && field.label.chars().count() <= MAX_LABEL_CHARS
        })
        && fields
            .request
            .as_deref()
            .is_none_or(|id| segment(id).is_ok());
    let total: usize = fields
        .values
        .values()
        .map(|value| value.expose().len())
        .sum();
    let sealed_ok = !fields.values.is_empty()
        && total <= SecretValue::MAX_LEN
        && fields
            .values
            .values()
            .all(|value| value.expose().len() >= MIN_FORM_VALUE)
        && fields.values.iter().all(|(name, value)| {
            fields.field(name).is_some_and(|field| {
                field.kind.is_multiline()
                    || !value.expose().iter().any(|b| matches!(b, b'\n' | b'\r'))
            })
        });
    (shaped && sealed_ok)
        .then_some(())
        .ok_or(Code::SecretValueInvalid)
}
