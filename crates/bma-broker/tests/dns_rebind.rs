//! Every connection resolves and screens again, and one refused answer refuses the whole dial:
//! a name that turns private between two calls, or answers public and private at once, never
//! reaches the private address.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::sync::Arc;

use bma_broker::{Binding, BoundUrl, Cidr, HostPattern, Profile, Scope, screen};
use bma_types::Code;
use support::{BOUND_IP, Net, Pki, Server, binding, broker, call, reply};

async fn ok_server(pki: &Pki) -> Server {
    Server::start(
        pki.server(&["api.example.com"], &[b"http/1.1"]),
        Arc::new(|_| reply(200, &[], b"ok")),
    )
    .await
}

#[tokio::test]
async fn a_name_that_turns_loopback_on_the_second_query_is_refused_the_second_time() {
    let pki = Pki::new();
    let server = ok_server(&pki).await;
    let net = Arc::new(Net::default());
    net.answer("api.example.com", &[&[BOUND_IP], &["127.0.0.1"]])
        .route(BOUND_IP, server.addr)
        .route("127.0.0.1", server.addr);
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let broker = broker(&net, &pki);
    assert_eq!(
        broker
            .fetch(call("https://api.example.com/", &hosts, &scope))
            .await
            .unwrap()
            .status,
        200
    );
    let refusal = broker
        .fetch(call("https://api.example.com/", &hosts, &scope))
        .await
        .err()
        .unwrap();
    assert_eq!(refusal.code, Code::HostPrivateAddress);
    assert_eq!(server.connections(), 1);
    assert_eq!(net.lookups.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert!(
        !net.dialed
            .lock()
            .unwrap()
            .contains(&"127.0.0.1".parse().unwrap())
    );
}

#[tokio::test]
async fn a_mixed_answer_is_refused_whole_and_nothing_is_dialed() {
    let pki = Pki::new();
    let server = ok_server(&pki).await;
    let net = Arc::new(Net::default());
    net.answer("api.example.com", &[&[BOUND_IP, "10.0.0.7"]])
        .route(BOUND_IP, server.addr);
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let refusal = broker(&net, &pki)
        .fetch(call("https://api.example.com/", &hosts, &scope))
        .await
        .err()
        .unwrap();
    assert_eq!(refusal.code, Code::HostPrivateAddress);
    assert!(net.dialed.lock().unwrap().is_empty());
    assert_eq!(server.connections(), 0);
}

async fn screened(
    answer: &[&str],
    url: &str,
    binding: &Binding,
    profile: &Profile,
) -> Result<bool, Code> {
    let net = Net::default();
    net.answer("api.example.com", &[answer]);
    screen(&BoundUrl::parse(url).unwrap(), binding, profile, &net)
        .await
        .map(|s| s.private)
}

#[tokio::test]
async fn the_cloud_admits_public_addresses_only() {
    let cloud = Profile::Cloud {
        deny: vec!["23.0.0.0/24".parse::<Cidr>().unwrap()],
    };
    let private_ok = Binding::new(
        vec![HostPattern::parse("api.example.com").unwrap()],
        vec![],
        true,
    );
    let url = "https://api.example.com/";
    for refused in [
        "169.254.169.254",
        "127.0.0.1",
        "10.0.0.1",
        "fe80::1",
        "0.0.0.0",
        "23.0.0.9",
        "::ffff:127.0.0.1",
    ] {
        assert_eq!(
            screened(&[refused], url, &private_ok, &cloud).await,
            Err(Code::HostPrivateAddress),
            "{refused}"
        );
    }
    assert_eq!(
        screened(&["24.0.0.1", "2600::1"], url, &private_ok, &cloud).await,
        Ok(false)
    );
    // A denied range is denied in every IPv6 spelling of its addresses.
    for spelled in [
        "::ffff:23.0.0.9",
        "64:ff9b::1700:9",
        "2002:1700:9::1",
        "2001:0:1700:9::e8ff:fff6",
    ] {
        assert_eq!(
            screened(&[spelled], url, &private_ok, &cloud).await,
            Err(Code::HostPrivateAddress),
            "{spelled}"
        );
    }
    assert_eq!(
        screened(&[], url, &private_ok, &cloud).await,
        Err(Code::HostDns)
    );
    // An IP literal is screened too, even when the binding lists it.
    let literal = Binding::new(vec![HostPattern::parse("10.0.0.1").unwrap()], vec![], true);
    assert_eq!(
        screened(&[], "https://10.0.0.1/", &literal, &cloud).await,
        Err(Code::HostPrivateAddress)
    );
}

#[tokio::test]
async fn a_helper_dials_private_only_when_the_binding_and_the_person_allow_it() {
    let allow = Binding::new(
        vec![HostPattern::parse("api.example.com").unwrap()],
        vec![],
        true,
    );
    let deny = Binding::new(
        vec![HostPattern::parse("api.example.com").unwrap()],
        vec![],
        false,
    );
    let marked = Profile::Helper { local_marked: true };
    let unmarked = Profile::Helper {
        local_marked: false,
    };
    let url = "https://api.example.com/";
    assert_eq!(
        screened(&["127.0.0.1"], url, &allow, &marked).await,
        Ok(true)
    );
    assert_eq!(
        screened(&["192.168.1.5"], url, &allow, &marked).await,
        Ok(true)
    );
    assert_eq!(
        screened(&["127.0.0.1"], url, &deny, &marked).await,
        Err(Code::HostPrivateAddress)
    );
    assert_eq!(
        screened(&["127.0.0.1"], url, &allow, &unmarked).await,
        Err(Code::HostPrivateAddress)
    );
    for never in ["169.254.169.254", "fe80::1", "0.0.0.0", "224.0.0.1"] {
        assert_eq!(
            screened(&[never], url, &allow, &marked).await,
            Err(Code::HostPrivateAddress),
            "{never}"
        );
    }
    assert_eq!(
        screened(&["24.0.0.1"], url, &deny, &unmarked).await,
        Ok(false)
    );
}

/// The production resolver reads the system's configuration. A machine without a network may
/// fail the lookup; any answer it gives for `localhost` is loopback, and so refused by the cloud.
#[tokio::test]
async fn the_system_resolver_answers_absolute_names() {
    use bma_broker::{HickoryResolve, Resolve};
    let Ok(resolver) = HickoryResolve::from_system() else {
        return;
    };
    if let Ok(answers) = resolver.lookup("localhost").await {
        assert!(answers.iter().all(|ip| ip.is_loopback()), "{answers:?}");
    }
}
