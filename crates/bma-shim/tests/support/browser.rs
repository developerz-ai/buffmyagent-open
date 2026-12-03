//! Playing the person: a state directory per test, the browser's GET to the loopback, and a
//! whole sign-in through the fake hub.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bma_shim::{SignIn, login};
use bma_types::Code;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::{FakeApp, decode};

pub fn state_dir() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!("bma-shim-oauth-{}-{n}", std::process::id()))
}

pub fn port_of(redirect: &str) -> u16 {
    let rest = redirect.strip_prefix("http://127.0.0.1:").unwrap();
    rest.split('/').next().unwrap().parse().unwrap()
}

/// What a browser does with the redirect: one GET, the answer read whole.
pub async fn browser_get(port: u16, query: &str) -> String {
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let request =
        format!("GET /callback?{query} HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\n\r\n");
    tcp.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    tcp.read_to_string(&mut answer).await.unwrap();
    answer
}

pub fn query_of(url: &str) -> HashMap<String, String> {
    let (_, query) = url.split_once('?').unwrap();
    query
        .split('&')
        .map(|pair| pair.split_once('=').unwrap())
        .map(|(k, v)| (decode(k), decode(v)))
        .collect()
}

/// Signs in through the fake, playing the browser. Returns the authorization URL's query.
pub async fn sign_in_through(
    fake: &FakeApp,
    sign_in: &SignIn,
) -> (Result<(), Code>, HashMap<String, String>) {
    fake.state
        .lock()
        .unwrap()
        .codes
        .insert("code-one".to_owned());
    let seen = Arc::new(std::sync::Mutex::new(HashMap::new()));
    let keep = seen.clone();
    let outcome = login(sign_in, move |url| {
        let query = query_of(url);
        *keep.lock().unwrap() = query.clone();
        let port = port_of(&query["redirect_uri"]);
        let state = query["state"].clone();
        tokio::spawn(
            async move { browser_get(port, &format!("state={state}&code=code-one")).await },
        );
    })
    .await;
    let query = seen.lock().unwrap().clone();
    (outcome, query)
}
