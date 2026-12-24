//! What a credential form must be when it is made and when its entry is sealed (plan 104 slice
//! 27, point 3). An entry that was sealed keeps opening: a word or a character added to the
//! rules later binds the next form, not the ones people already answered.

use std::fmt;

use bma_canon::{MAX_FIELDS, is_field_name};
use bma_types::Code;

use super::field_type::FieldType;
use super::fields::{FormField, MAX_LABEL_CHARS, SealedFields};
use super::forced::{Forced, is_plain_label};

/// One field of a form that nobody has answered yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AskedField {
    /// The field.
    pub field: FormField,
    /// The form itself marks it `secret`.
    pub secret: bool,
}

/// Why a form is refused when it is made. Its text goes to whoever wrote the form: it names the
/// field and says what to change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FormFault {
    /// No field, or more than [`MAX_FIELDS`].
    Count,
    /// The field at this index has no usable name.
    Name(usize),
    /// Two fields have this name.
    Twice(String),
    /// The label of this field is too long or does not read as it looks.
    Label(String),
    /// The name or label of this field holds a secret word and the form does not mark it
    /// `secret`: it would be sealed, and a value under 8 bytes refused.
    SecretWord(String),
}

impl fmt::Display for FormFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Count => write!(f, "a form has 1 to {MAX_FIELDS} fields"),
            Self::Name(at) => write!(
                f,
                "field {at} has no usable name: lower case letters, digits and _, 32 at most, a letter first"
            ),
            Self::Twice(name) => write!(f, "two fields are named {name}: rename one"),
            Self::Label(name) => write!(
                f,
                "the label of field {name} does not read as it looks: at most {MAX_LABEL_CHARS} characters, each one visible, no enclosed letter or small capital, and no word of two alphabets"
            ),
            Self::SecretWord(name) => write!(
                f,
                "field {name} has a secret word in its name or label and is not marked secret: rename it, or mark it secret if a person types a secret of 8 bytes or more there"
            ),
        }
    }
}

/// Judges a form when it is made, before a person sees it: a form that passes can be answered.
/// A field with a secret word in its name or label must be marked `secret`, or renamed. Two
/// kinds of field need neither: one whose value is picked ([`FieldType::is_picked`]), and a
/// `username`, which is sealed as an access key ID is.
///
/// # Errors
///
/// The first [`FormFault`], in the order of the fields.
pub fn check_form(form: &[AskedField]) -> Result<(), FormFault> {
    if !(1..=MAX_FIELDS).contains(&form.len()) {
        return Err(FormFault::Count);
    }
    for (at, asked) in form.iter().enumerate() {
        let field = &asked.field;
        let name = || field.name.clone();
        if !is_field_name(&field.name) {
            return Err(FormFault::Name(at));
        }
        if form[..at]
            .iter()
            .any(|other| other.field.name == field.name)
        {
            return Err(FormFault::Twice(name()));
        }
        if field.label.chars().count() > MAX_LABEL_CHARS || !is_plain_label(&field.label) {
            return Err(FormFault::Label(name()));
        }
        let typed_in_the_open = !asked.secret && field.kind != FieldType::Username;
        if typed_in_the_open && field.forced() == Some(Forced::Name) {
            return Err(FormFault::SecretWord(name()));
        }
    }
    Ok(())
}

/// Judges a form when its entry is sealed, in the page and in the sidecar: every label reads as
/// it looks, and every field that must be sealed is ([`FormField::forced`]).
///
/// # Errors
///
/// `X_SECRET_VALUE_INVALID`.
pub fn check_sealing(fields: &SealedFields) -> Result<(), Code> {
    let fits = |field: &FormField| {
        is_plain_label(&field.label)
            && (field.forced().is_none() || fields.value(&field.name).is_some())
    };
    let ok = fields.form().iter().all(fits);
    ok.then_some(()).ok_or(Code::SecretValueInvalid)
}
