//! A proxy that needs a login never reaches a run: the spawn refuses it before any process
//! starts. A proxy with no login is in the run's environment, and nothing else of it is.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

mod support;

use std::time::Duration;

use bma_proc::{Output, ProxySetting};
use bma_types::Code;
use support::{scratch, sh, spawner};

#[tokio::test(flavor = "multi_thread")]
async fn a_proxy_with_a_login_is_refused_before_spawn() {
    let dir = scratch();
    let marker = dir.path().join("started");
    let script = format!("touch {}", marker.display());
    for (address, needs_login) in [
        ("http://person:pass-word@proxy.example.com:3128", false),
        ("http://proxy.example.com:3128", true),
    ] {
        let mut spec = sh(dir.path(), if needs_login { "a" } else { "b" }, &script);
        spec.proxy = Some(ProxySetting {
            address: address.into(),
            needs_login,
        });
        let refused = spawner().spawn("proxied", spec).err();
        assert_eq!(refused, Some(Code::HostProxyRefused));
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!marker.exists(), "a process started");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_proxy_with_no_login_is_in_the_environment_and_nothing_more() {
    let dir = scratch();
    let mut spec = sh(dir.path(), "w", "env");
    spec.proxy = Some(ProxySetting {
        address: "http://proxy.example.com:3128".into(),
        needs_login: false,
    });
    let child = spawner().spawn("open-proxy", spec).unwrap();
    let mut lines = child.lines().unwrap();
    let mut env = Vec::new();
    while let Some(Output::Line { bytes, .. }) = lines.next().await {
        env.push(String::from_utf8_lossy(&bytes).into_owned());
    }
    child.wait().await;
    for name in ["HTTPS_PROXY", "ALL_PROXY", "https_proxy", "all_proxy"] {
        assert!(
            env.contains(&format!("{name}=http://proxy.example.com:3128")),
            "{name} missing: {env:?}"
        );
    }
    let proxy_lines = env
        .iter()
        .filter(|line| line.to_ascii_lowercase().contains("proxy"));
    assert_eq!(proxy_lines.count(), 4, "{env:?}");
    assert!(!env.iter().any(|line| line.contains('@')));
}
