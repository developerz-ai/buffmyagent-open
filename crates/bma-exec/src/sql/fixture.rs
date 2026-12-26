//! Test parts for the dialects' own sessions: a target, a login and a session, built without a
//! vault or an executor. Made-up values only.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use bma_broker::{BoundUrl, Needles, SecretBytes};
use zeroize::Zeroizing;

use super::credential::Login;
use super::target::{Place, Session, Target};

/// The user of [`parts`].
pub const USER: &str = "reader";
/// The password of [`parts`]. Made up.
pub const PASSWORD: &str = "not-a-real-db-password-0001";

/// A login as `user` with `password`.
pub fn login(user: &str, password: &str) -> Login {
    let secret = SecretBytes::new(password.as_bytes().to_vec());
    Login {
        user: user.to_owned(),
        password: Zeroizing::new(password.to_owned()),
        needles: Needles::build(&[&secret], &[]).unwrap().0,
        warnings: Vec::new(),
    }
}

/// A target bound to `host:port`, database `database`, dialed at `addrs`, local allowed.
pub fn target(host: &str, port: u16, database: &str, addrs: Vec<IpAddr>) -> Target {
    Target {
        place: Place {
            url: BoundUrl::parse(&format!("https://{host}:{port}/")).unwrap(),
            database: database.to_owned(),
        },
        addrs,
        local_allowed: true,
        private: true,
    }
}

/// [`target`] with no address, and the [`USER`] login.
pub fn parts(host: &str, port: u16, database: &str) -> (Target, Login) {
    (
        target(host, port, database, Vec::new()),
        login(USER, PASSWORD),
    )
}

/// A session of `target` as `login`, 30 seconds from now.
pub fn session<'a>(target: &'a Target, login: &'a Login, read_only: bool) -> Session<'a> {
    Session {
        target,
        login,
        read_only,
        look: None,
        until: Instant::now() + Duration::from_secs(30),
        cancels: super::guard::Cancels::default(),
    }
}
