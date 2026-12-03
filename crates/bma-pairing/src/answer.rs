//! The person's answer to `Same words in your browser? [y/N]`, and the slug rule of the state
//! directory.

use bma_approval::Refusal;

use crate::enrol::{Checked, invalid};

/// How the person answered `Same words in your browser? [y/N]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer<'a> {
    /// `y`.
    Yes,
    /// Anything else, or the 10 minute timeout.
    No,
    /// `--assume-phrase`: the words the person read in the browser, given up front.
    AssumePhrase(&'a str),
}

/// The person's answer. Yes, or the assumed words equal to this helper's, keeps the pairing.
///
/// # Errors
///
/// `X_HELPER_ENROLMENT_INVALID` on no, a timeout, or assumed words that differ: the caller deletes
/// its keys and sends `enrol-deny`.
pub fn accept(checked: Checked, answer: Answer<'_>) -> Result<Checked, Refusal> {
    let ours = checked.phrase.join(" ");
    let same = match answer {
        Answer::Yes => true,
        Answer::No => false,
        Answer::AssumePhrase(words) => {
            words
                .split_whitespace()
                .map(str::to_ascii_lowercase)
                .collect::<Vec<_>>()
                .join(" ")
                == ours
        }
    };
    if !same {
        return Err(invalid());
    }
    Ok(Checked {
        phrase_confirmed: true,
        ..checked
    })
}

/// An org slug the state directory may be named after: 1 to 64 of `a-z`, `0-9`, `-`, not
/// starting with `-`. Anything else (`../x`) could leave the directory.
#[must_use]
pub fn is_org_slug(slug: &str) -> bool {
    (1..=64).contains(&slug.len())
        && !slug.starts_with('-')
        && slug
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}
