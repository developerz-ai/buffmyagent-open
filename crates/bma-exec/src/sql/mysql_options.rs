//! How a MySQL session is dialed ([`super::mysql`]).

use sqlx::ConnectOptions;
use sqlx::mysql::{MySqlConnectOptions, MySqlSslMode};

use super::target::{Session, Tls};

pub(super) fn options(session: &Session<'_>, addr: std::net::IpAddr) -> MySqlConnectOptions {
    let target = session.target;
    let ssl = match target.tls(addr) {
        Tls::VerifyFull => MySqlSslMode::VerifyIdentity,
        Tls::Private => MySqlSslMode::Required,
        Tls::Loopback => MySqlSslMode::Preferred,
    };
    MySqlConnectOptions::new()
        .host(&addr.to_string())
        .tls_sni_servername(&target.place.server_name())
        .port(target.place.url.port())
        .username(&session.login.user)
        .password(&session.login.password)
        .database(&target.place.database)
        .ssl_mode(ssl)
        .statement_cache_capacity(0)
        .pipes_as_concat(false)
        .disable_statement_logging()
}
