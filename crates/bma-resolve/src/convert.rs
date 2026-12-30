//! The sealed wire shapes of `bma-vault` turned into the broker's types, so slices 104/09 to 11
//! enforce exactly what was sealed: the binding through `bma_broker::Binding`, the injection
//! through `bma_broker::Injection` (checked by its own `validate`), and a sealed form's rules
//! through `bma_broker::InjectRule` (slice 27): the vault writes each rule's JCS, the broker
//! reads it with its own strict reader and checks it, so the two crates share a text and no
//! code.

use bma_broker::inject_plan::Fields;
use bma_broker::{Binding, HostPattern, InjectRule, Injection as Broker, SecretBytes};
use bma_types::Code;
use bma_vault::managed::forced::is_credential_name;
use bma_vault::managed::{InjectRules, SealedFields};
use bma_vault::{Injection, ItemBinding};

use crate::input::ResolvedForm;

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
        Injection::BasicPair { key } => Broker::BasicPair { key },
        Injection::Header { name, prefix } => Broker::Header { name, prefix },
        Injection::Query { name } => Broker::Query { name },
        Injection::AwsSigv4 { region, service } => Broker::AwsSigv4 { region, service },
        Injection::SqlPassword => Broker::SqlPassword,
        Injection::OauthAccessToken => Broker::OauthAccessToken,
        Injection::Xoauth2 => Broker::Xoauth2,
        Injection::Env { name } => Broker::Env { name },
        Injection::ProxyBasic { username } => Broker::ProxyBasic { username },
        Injection::Socks5Userpass { username } => Broker::Socks5Userpass { username },
        Injection::Rules => Broker::Rules,
    };
    inject.validate()?;
    Ok(inject)
}

/// The sealed rules as the broker applies them, each checked by the broker.
///
/// # Errors
///
/// `X_SECRET_FORMAT_UNSUPPORTED` for a rule the broker does not read or refuses.
pub fn rules(sealed: &InjectRules) -> Result<Vec<InjectRule>, Code> {
    let refused = Code::SecretFormatUnsupported;
    sealed
        .texts()
        .map_err(|_| refused)?
        .iter()
        .map(|text| {
            let rule: InjectRule = serde_json::from_str(text).map_err(|_| refused)?;
            rule.check().map(|()| rule)
        })
        .collect()
}

/// A sealed form as the executor uses it: the sealed values moved into the broker's locked
/// buffers, the rules, and the names a plain value may be handed in under (a form field that is
/// not sealed; the forced-secret rule had its say when the entry was sealed).
///
/// # Errors
///
/// As [`rules`]; the broker's refusal of a field name.
pub fn form(sealed: SealedFields) -> Result<ResolvedForm, Code> {
    let (values, listed, sealed_rules) = sealed.into_parts();
    let rules = rules(&sealed_rules)?;
    let plain_names = listed
        .iter()
        .filter(|field| !values.contains_key(&field.name))
        .map(|field| field.name.clone())
        .collect();
    let key_ids = listed
        .iter()
        .filter(|field| field.is_key_id() && values.contains_key(&field.name))
        .map(|field| field.name.clone())
        .collect();
    let mut fields = Fields::new();
    for (name, value) in values {
        let bytes = SecretBytes::new(std::mem::take(&mut *value.into_bytes()));
        fields
            .insert_sealed(&name, bytes)
            .map_err(|refusal| refusal.code)?;
    }
    Ok(ResolvedForm {
        fields,
        rules,
        plain_names,
        key_ids,
    })
}

/// Whether a call could use the rules of `sealed` at `now`: the broker's own plan builder, over
/// the sealed values and a stand-in for each plain field the form lists. It refuses a name no
/// field of the form has, a password, secret key or seed slot that names a field which is not
/// sealed, two rules on one position, a one-time-code variable that shadows a field or that
/// nothing reads, and a seed that is not base32. Two rules a plan would build are refused as
/// well: a header, query parameter, form field or JSON member with the name of a credential
/// (`authorization`, a cookie, a name like `x-api-key` or `access_token`) that reads nothing
/// sealed, so a key was typed where it is not sealed (`credential_name`), and a database login
/// whose user or database is sealed, which no `sql` call can use.
///
/// # Errors
///
/// As [`rules`], and the plan builder's refusal (`X_SECRET_FORMAT_UNSUPPORTED`,
/// `X_SECRET_VALUE_INVALID` for a seed).
pub fn check_usable(sealed: &SealedFields, now: u64) -> Result<(), Code> {
    let rules = rules(&sealed.rules)?;
    let mut fields = Fields::new();
    for (name, value) in sealed.values() {
        // A copy in a buffer that wipes itself, dropped with this check.
        let copy = SecretBytes::new(value.expose().to_vec());
        fields
            .insert_sealed(name, copy)
            .map_err(|refusal| refusal.code)?;
    }
    for field in sealed.form() {
        if sealed.value(&field.name).is_none() {
            fields
                .insert_agent(&field.name, String::from("x"))
                .map_err(|refusal| refusal.code)?;
        }
    }
    bma_broker::InjectPlan::build(&rules, &fields, now).map_err(|refusal| refusal.code)?;
    let is_sealed = |name: &str| sealed.value(name).is_some();
    let is_code = |name: &str| {
        let into =
            |rule: &InjectRule| matches!(rule, InjectRule::Totp { into, .. } if into == name);
        rules.iter().any(into)
    };
    let is_picked = |name: &str| {
        sealed
            .field(name)
            .is_some_and(|field| field.kind.is_picked())
    };
    for rule in &rules {
        let fits = match (rule, credential_name(rule)) {
            (_, Some(at)) => {
                let read = rule.reads()?;
                // A value picked from the page is no key; a header by such a name is a
                // credential whatever it reads.
                let picked = at == At::Request && !read.is_empty();
                read.iter().any(|name| is_sealed(name) || is_code(name))
                    || (picked && read.iter().all(|name| is_picked(name)))
            }
            (
                InjectRule::SqlLogin {
                    username, database, ..
                },
                _,
            ) => !is_sealed(username) && !is_sealed(database),
            _ => true,
        };
        if !fits {
            return Err(Code::SecretFormatUnsupported);
        }
    }
    Ok(())
}

/// Where a rule writes under a credential's name.
#[derive(Clone, Copy, PartialEq, Eq)]
enum At {
    /// In a header.
    Header,
    /// In the query, the form body or the JSON body.
    Request,
}

/// Where `rule` writes, when the name it writes under is a credential's. Of a JSON pointer the
/// name is its last part that is not an index: `/auth/password`, `/keys/0`.
fn credential_name(rule: &InjectRule) -> Option<At> {
    let (at, name) = match rule {
        InjectRule::Header { name, .. } => (At::Header, name.clone()),
        InjectRule::Query { name, .. } | InjectRule::FormBody { name, .. } => {
            (At::Request, name.clone())
        }
        InjectRule::JsonBody { pointer, .. } => {
            let is_index = |part: &&str| part.bytes().all(|byte| byte.is_ascii_digit());
            let name = pointer.rsplit('/').find(|part| !is_index(part))?;
            (At::Request, name.replace("~1", "/").replace("~0", "~"))
        }
        _ => return None,
    };
    is_credential_name(&name).then_some(at)
}
