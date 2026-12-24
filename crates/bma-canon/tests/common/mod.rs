//! A context and requests shared by the drift and property tests.

use bma_canon::{CanonicalRequest, RequestContext, http_request};

pub fn context() -> RequestContext {
    RequestContext {
        org: "0192f0c0-1111-7000-8000-000000000001".to_owned(),
        project: "0192f0c0-2222-7000-8000-000000000002".to_owned(),
        connection: "0192f0c0-3333-7000-8000-000000000003".to_owned(),
        actor: "user:0192f0c0-4444-7000-8000-000000000004".to_owned(),
        run: None,
        nonce: "AAECAwQFBgcICQoLDA0ODw".to_owned(),
        exp: 1_893_456_000,
        fields: std::collections::BTreeMap::new(),
    }
}

pub fn post(url: &str, headers: &[(&str, &str)], body: &[u8]) -> CanonicalRequest {
    http_request(&context(), "POST", url, headers, body).unwrap()
}
