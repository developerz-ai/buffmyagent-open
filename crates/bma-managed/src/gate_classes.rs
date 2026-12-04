//! A sealed gate class must be able to match (104/25 steps 14 and 15). A person who turns on
//! "require my phone for dangerous calls" with a class whose rules could never fire on this
//! secret would get a secret that looks guarded and is not, so `seal` and `regate` refuse it,
//! with a cause the app can show.
//!
//! What can match is read from the built-in human-required set (`bma_approval`), as far as a
//! sealed secret can satisfy it: a rule that asks for facts about the connection is not counted,
//! because nothing sealed states them, and a rule that asks for a secret tag counts only when
//! the secret carries one of its tags. So `payment` needs the tag `payments` and
//! `production_deploy` the tag `production`; `destroy_data` needs none. A class no built-in rule
//! has is accepted: the sidecar gates every call of such a secret.
//!
//! The sidecar's gate is wider than this check, on purpose (its `gate.rs`): what is accepted
//! here always has a rule that can fire there.

use bma_approval::GateSet;
use bma_types::Code;
use bma_vault::managed::ManagedPlain;

/// The cause of a refused class. Fixed text: nothing of the entry is echoed.
pub const UNREACHABLE_CLASS: &str = "a signed gate class can never match this secret: tag the secret `payments` for `payment`, `production` for `production_deploy`";

/// Why `seal` or `regate` refused: the code, and for a refusal a person can fix by entering the
/// secret differently, a fixed sentence. Compares equal to its [`Code`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused {
    /// The refusal.
    pub code: Code,
    /// A fixed sentence for the person, or `None`.
    pub cause: Option<&'static str>,
}

impl From<Code> for Refused {
    fn from(code: Code) -> Self {
        Self { code, cause: None }
    }
}

impl PartialEq<Code> for Refused {
    fn eq(&self, other: &Code) -> bool {
        self.code == *other
    }
}

/// Whether some built-in rule of `class` can fire for a secret tagged `tags`, or the class is
/// one no built-in rule has.
#[must_use]
pub fn class_can_match(class: &str, tags: &[String]) -> bool {
    let builtin = GateSet::builtin();
    let mut rules = builtin.rules.iter().filter(|rule| rule.class == class);
    let mut known = false;
    let reachable = rules.by_ref().any(|rule| {
        known = true;
        rule.matches.connection.is_none()
            && rule
                .matches
                .secret_tags_any
                .as_ref()
                .is_none_or(|any| any.iter().any(|tag| tags.contains(tag)))
    });
    reachable || !known
}

/// Refuses a plaintext whose signed gates list a class that can never match it.
pub(crate) fn check_classes(plain: &ManagedPlain) -> Result<(), Refused> {
    let Some(gates) = &plain.signed_gates else {
        return Ok(());
    };
    if gates
        .classes()
        .iter()
        .all(|class| class_can_match(class, &plain.tags))
    {
        return Ok(());
    }
    Err(Refused {
        code: Code::SecretValueInvalid,
        cause: Some(UNREACHABLE_CLASS),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_class_needs_its_tag_and_an_unknown_class_is_accepted() {
        let tags =
            |list: &[&str]| -> Vec<String> { list.iter().map(|t| (*t).to_owned()).collect() };
        assert!(!class_can_match("payment", &tags(&["stripe"])));
        assert!(class_can_match("payment", &tags(&["stripe", "payments"])));
        assert!(!class_can_match("production_deploy", &tags(&["payments"])));
        assert!(class_can_match("production_deploy", &tags(&["production"])));
        assert!(class_can_match("destroy_data", &tags(&[])));
        assert!(class_can_match("a_class_of_a_later_build", &tags(&[])));
    }
}
