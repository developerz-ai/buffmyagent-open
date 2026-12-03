//! [`Token`], a bearer that prints as a placeholder, and [`Credentials`], where the forwarder
//! gets one: the person's sign-in in attended mode, the run's token inside the daemon.

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use bma_broker::SecretBytes;
use bma_types::Code;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// A bearer token or a refresh token. No `Display`, `Debug` prints a placeholder, the bytes are
/// zeroed on drop.
#[derive(Clone)]
pub struct Token(Zeroizing<String>);

impl Token {
    /// Takes the value.
    #[must_use]
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    /// The value, for a form body or the keystore record. Never for a log.
    #[must_use]
    pub fn reveal(&self) -> &str {
        &self.0
    }

    /// A copy the broker injects and scrubs from everything it returns.
    #[must_use]
    pub fn secret(&self) -> SecretBytes {
        SecretBytes::new(self.0.as_bytes().to_vec())
    }

    /// Equality in constant time: which of two tokens a 401 answered.
    #[must_use]
    pub fn same_as(&self, other: &Token) -> bool {
        self.0.as_bytes().ct_eq(other.0.as_bytes()).into()
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(<redacted>)")
    }
}

/// The future a [`Credentials`] method returns.
pub type Pending<'a> = Pin<Box<dyn Future<Output = Result<Option<Token>, Code>> + Send + 'a>>;

/// Where the forwarder gets its bearer. A seam: the daemon gives a run's token, attended mode the
/// keystore's, tests a fixed one.
pub trait Credentials: Send + Sync {
    /// The token to send now. `None`: signed out.
    fn current(&self) -> Pending<'_>;

    /// A token other than `stale`, which the upstream just refused: refreshed, or one another
    /// process stored meanwhile. `None`: there is none, the person signs in again.
    fn refreshed<'a>(&'a self, stale: &'a Token) -> Pending<'a>;
}

/// One token that never refreshes: a run's, held by the daemon, or a test's.
pub struct Fixed(Option<Token>);

impl Fixed {
    /// Holds `token`; `None` is signed out.
    #[must_use]
    pub fn new(token: Option<Token>) -> Self {
        Self(token)
    }
}

impl Credentials for Fixed {
    fn current(&self) -> Pending<'_> {
        let token = self.0.clone();
        Box::pin(async move { Ok(token) })
    }

    fn refreshed<'a>(&'a self, _stale: &'a Token) -> Pending<'a> {
        Box::pin(async { Ok(None) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_prints_the_value() {
        let token = Token::new("canary-value-1234".to_owned());
        assert_eq!(format!("{token:?}"), "Token(<redacted>)");
        assert!(token.same_as(&Token::new("canary-value-1234".to_owned())));
        assert!(!token.same_as(&Token::new("canary-value-1235".to_owned())));
    }

    #[tokio::test]
    async fn a_fixed_token_never_refreshes() {
        let token = Token::new("t".to_owned());
        let fixed = Fixed::new(Some(token.clone()));
        assert!(fixed.current().await.unwrap().unwrap().same_as(&token));
        assert!(fixed.refreshed(&token).await.unwrap().is_none());
    }
}
