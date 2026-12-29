//! A rule on a header's name holds whichever way the rule or the call spells it: CGI, WSGI and PHP
//! servers hand a program `x_http_method` and `x-http-method` as one name.

#![cfg(test)]

mod support;

use bma_approval::matcher::Match;
use serde_json::json;
use support::payment_facts;

#[test]
fn a_header_name_matches_in_every_spelling_a_server_takes_for_it() {
    for (rule, sent, expected) in [
        ("x-acme.action", "x-acme.action", true),
        ("x-acme.action", "X-Acme_Action", true),
        ("x_http_method", "x-http-method", true),
        ("x-http-method", "x_http_method", true),
        ("x-http-method", "x-http-method-override", false),
    ] {
        let mut call = payment_facts();
        call.http.as_mut().unwrap().header_names = vec![sent.to_owned()];
        let rule = json!({ "http": { "headerNameAny": [rule] } });
        let rule: Match = serde_json::from_value(rule).unwrap();
        rule.validate().unwrap();
        assert_eq!(call.matches(&rule), expected, "{sent}");
    }
}
