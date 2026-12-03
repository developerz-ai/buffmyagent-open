//! A stdio connector's environment (slice 11, step 10): a secret enters only the process of the
//! connector its sealed binding names, as the variable its sealed injection names.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-broker/tests/support/mod.rs"]
mod support;

mod mcp_support;

use std::str::FromStr;
use std::sync::Arc;

use bma_broker::HostPattern;
use bma_exec::stdio_env::{EnvVar, StdioEnv, child_env, marker};
use bma_types::{Code, ConnectionId};
use bma_vault::Injection;
use mcp_support::{CONNECTION, OTHER_CONNECTION, executor, item_id, org, seal};
use support::{Net, Pki, broker};

const VALUE: &[u8] = b"canary-stdio-token-0001";

fn connector(text: &str) -> ConnectionId {
    ConnectionId::from_str(text).unwrap()
}

fn var(name: &str) -> EnvVar {
    EnvVar {
        name: name.into(),
        reference: "bma://stdio-token".into(),
        item: item_id(1),
    }
}

fn env_inject(name: &str) -> Injection {
    Injection::Env { name: name.into() }
}

#[tokio::test]
async fn a_secret_bound_to_connector_a_is_refused_for_connector_b() {
    let exec = executor(broker(&Arc::new(Net::default()), &Pki::new()));
    let a = connector(CONNECTION);
    let items = [seal(
        item_id(1),
        VALUE,
        &[&marker(a)],
        env_inject("API_TOKEN"),
    )];
    let vars = [var("API_TOKEN")];
    let env = child_env(
        &exec,
        &StdioEnv {
            org: org(),
            connector: a,
            vars: &vars,
            items: &items,
        },
    )
    .await
    .unwrap();
    assert_eq!(env.vars.len(), 1);
    assert_eq!(env.vars[0].0, "API_TOKEN");
    #[allow(clippy::disallowed_methods)] // The test reads the value it sealed.
    let value = env.vars[0].1.expose().to_vec();
    assert_eq!(value, VALUE);
    assert_eq!(format!("{env:?}"), r#"["API_TOKEN"]"#);
    let for_b = StdioEnv {
        org: org(),
        connector: connector(OTHER_CONNECTION),
        vars: &vars,
        items: &items,
    };
    let refused = child_env(&exec, &for_b).await.unwrap_err();
    assert_eq!(refused.code, Code::SecretBindingMismatch);
}

#[tokio::test]
async fn the_binding_must_be_exactly_the_marker_and_the_injection_this_variable() {
    let exec = executor(broker(&Arc::new(Net::default()), &Pki::new()));
    let a = connector(CONNECTION);
    let b = connector(OTHER_CONNECTION);
    let vars = [var("API_TOKEN")];
    let cases = [
        // Bound to A and B: not exactly this connector.
        seal(
            item_id(1),
            VALUE,
            &[&marker(a), &marker(b)],
            env_inject("API_TOKEN"),
        ),
        // An HTTP secret.
        seal(item_id(1), VALUE, &["api.example.com"], Injection::Bearer),
        // Another variable.
        seal(item_id(1), VALUE, &[&marker(a)], env_inject("OTHER_TOKEN")),
        // Not an env injection.
        seal(item_id(1), VALUE, &[&marker(a)], Injection::Bearer),
    ];
    for item in cases {
        let items = [item];
        let input = StdioEnv {
            org: org(),
            connector: a,
            vars: &vars,
            items: &items,
        };
        let refused = child_env(&exec, &input).await.unwrap_err();
        assert_eq!(refused.code, Code::SecretBindingMismatch);
    }
    // A repeated or malformed variable name is refused before anything is opened.
    let items = [seal(
        item_id(1),
        VALUE,
        &[&marker(a)],
        env_inject("API_TOKEN"),
    )];
    for vars in [vec![var("API_TOKEN"), var("API_TOKEN")], vec![var("lower")]] {
        let input = StdioEnv {
            org: org(),
            connector: a,
            vars: &vars,
            items: &items,
        };
        let refused = child_env(&exec, &input).await.unwrap_err();
        assert_eq!(refused.code, Code::BrokerRequestInvalid);
    }
}

#[test]
fn the_plans_marker_spelling_is_not_a_host_pattern() {
    let id = connector(CONNECTION);
    assert!(HostPattern::parse(&format!("stdio:{id}")).is_err());
    assert_eq!(marker(id), format!("stdio-{id}.invalid"));
    assert!(HostPattern::parse(&marker(id)).is_ok());
}
