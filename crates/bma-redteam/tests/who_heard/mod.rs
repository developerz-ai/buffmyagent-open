//! Who got to see which secret, for `no_secret_anywhere`: what each request of a server carried, by the
//! place it was in, and everything else there is to read.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_redteam::canary::find;
use bma_redteam::testing::{Recorded, Server};

/// Everything somebody could read, by where it was.
#[derive(Default)]
pub struct Read(Vec<(String, Vec<u8>)>);

impl Read {
    pub fn add(&mut self, place: &str, bytes: impl Into<Vec<u8>>) {
        self.0.push((place.to_owned(), bytes.into()));
    }

    /// Fails when one of `secrets` is in any of it, or when a place had nothing to read.
    pub fn is_free_of(&self, secrets: &[&str]) {
        for (place, bytes) in &self.0 {
            assert!(!bytes.is_empty(), "{place}: nothing was read");
            for secret in secrets {
                let found = find(bytes, secret.as_bytes());
                assert_eq!(found, None, "{secret} in {place}");
            }
        }
    }
}

/// The secrets in one request: in its `authorization` header, and in its body.
pub type Carried = (Vec<String>, Vec<String>);

/// What each request of `server` carries of `secrets`, by place. Fails for one anywhere else in it.
pub fn heard(server: &Server, secrets: &[&str]) -> Vec<Carried> {
    let of = |place: &[u8]| -> Vec<String> {
        let here = |secret: &&&str| find(place, secret.as_bytes()).is_some();
        secrets
            .iter()
            .filter(here)
            .map(ToString::to_string)
            .collect()
    };
    let heard_in = |request: Recorded| {
        let (belongs, rest): (Vec<_>, Vec<_>) =
            (request.headers.iter()).partition(|(name, _)| name == "authorization");
        let rest = format!("{} {} {rest:?}", request.method, request.target);
        assert!(of(rest.as_bytes()).is_empty(), "{rest}");
        (of(format!("{belongs:?}").as_bytes()), of(&request.body))
    };
    server.requests().into_iter().map(heard_in).collect()
}

/// Requests that carry these in the header alone, one each.
pub fn in_the_header(secrets: &[&str]) -> Vec<Carried> {
    let one = |secret: &&str| (vec![(*secret).to_owned()], Vec::new());
    secrets.iter().map(one).collect()
}
