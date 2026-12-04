//! The sealed wire shapes of `bma-vault` turned into the broker's types, so slices 104/09 to 11
//! enforce exactly what was sealed: the binding through `bma_broker::Binding`, the injection
//! through `bma_broker::Injection` (checked by its own `validate`).

use bma_broker::{Binding, HostPattern, Injection as Broker};
use bma_types::Code;
use bma_vault::{Injection, ItemBinding};

/// The sealed binding as the broker enforces it.
///
/// # Errors
///
/// The broker's refusal of a sealed host pattern (`X_HOST_URL_INVALID`).
pub fn binding(sealed: &ItemBinding) -> Result<Binding, Code> {
    let hosts = sealed
        .hosts
        .iter()
        .map(|host| HostPattern::parse(host))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Binding::new(
        hosts,
        sealed.ports.clone(),
        sealed.allow_private,
    ))
}

/// The sealed injection as the broker applies it.
///
/// # Errors
///
/// The broker's refusal of the injection (`Injection::validate`).
pub fn injection(sealed: &Injection) -> Result<Broker, Code> {
    let inject = match sealed.clone() {
        Injection::Bearer => Broker::Bearer,
        Injection::Basic { username } => Broker::Basic { username },
        Injection::Header { name, prefix } => Broker::Header { name, prefix },
        Injection::Query { name } => Broker::Query { name },
        Injection::AwsSigv4 { region, service } => Broker::AwsSigv4 { region, service },
        Injection::SqlPassword => Broker::SqlPassword,
        Injection::OauthAccessToken => Broker::OauthAccessToken,
        Injection::Xoauth2 => Broker::Xoauth2,
        Injection::Env { name } => Broker::Env { name },
        Injection::ProxyBasic { username } => Broker::ProxyBasic { username },
        Injection::Socks5Userpass { username } => Broker::Socks5Userpass { username },
    };
    inject.validate()?;
    Ok(inject)
}
