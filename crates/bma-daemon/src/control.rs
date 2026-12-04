//! The kill switch and the resume at the machine (`105/14`): the socket's `stop-all` and
//! `resume` lines, from `buffmyagent stop-all` and `buffmyagent resume`. The socket admits only
//! this user's processes, so a line here is the person at the machine.
//!
//! | Line | Does |
//! |---|---|
//! | `stop-all [--pause] [<slug>]` | the registered `kill` capability with `scope: all`, `by: local`, and with `--pause` a pause id `local-<ms>`, on each enrolment or the one named |
//! | `resume [<slug>]` | clears the pause of each enrolment or the one named. The only way besides a signed `bma.resume.v1` (`108/08`, not built): a cloud `resume` changes nothing |

use std::sync::Arc;

use bma_capability::{Host, Json};
use bma_types::Code;
use serde_json::{Value, json};

use crate::enrolment::EnrolmentCtx;

/// The enrolments a line names: all, or the one whose slug is given.
fn chosen<'a>(
    enrolments: &'a [Arc<EnrolmentCtx>],
    slug: Option<&str>,
) -> Result<Vec<&'a Arc<EnrolmentCtx>>, Code> {
    let all: Vec<_> = enrolments
        .iter()
        .filter(|ctx| slug.is_none_or(|slug| ctx.slug == slug))
        .collect();
    if slug.is_some() && all.is_empty() {
        return Err(Code::HelperEnrolmentInvalid);
    }
    Ok(all)
}

fn refused(code: Code) -> Value {
    json!({ "ok": false, "code": code.as_str() })
}

/// `stop-all [--pause] [<slug>]`.
pub async fn stop_all(enrolments: &[Arc<EnrolmentCtx>], words: &[&str]) -> Value {
    let pause = words.contains(&"--pause");
    let slug = words.iter().find(|word| !word.starts_with("--")).copied();
    let chosen = match chosen(enrolments, slug) {
        Ok(chosen) => chosen,
        Err(code) => return refused(code),
    };
    let mut body = Json::new();
    body.insert("scope".into(), Value::from("all"));
    body.insert("by".into(), Value::from("local"));
    if pause {
        let id = format!("local-{}", crate::hello::now_ms());
        body.insert("pause".into(), Value::from(id));
    }
    let kills = chosen.iter().map(|ctx| {
        let body = body.clone();
        async move {
            match crate::dispatch::kill(ctx, body).await {
                Ok(answer) => json!({ "org": ctx.slug, "answer": answer }),
                Err(refusal) => json!({ "org": ctx.slug, "code": refusal.code.as_str() }),
            }
        }
    });
    let rows = futures_util::future::join_all(kills).await;
    let done = rows.iter().all(|row| row["answer"]["done"] == true);
    json!({ "ok": true, "done": done, "enrolments": rows })
}

/// `resume [<slug>]`.
#[must_use]
pub fn resume(enrolments: &[Arc<EnrolmentCtx>], words: &[&str]) -> Value {
    let chosen = match chosen(enrolments, words.first().copied()) {
        Ok(chosen) => chosen,
        Err(code) => return refused(code),
    };
    let mut resumed = Vec::new();
    for ctx in chosen {
        if ctx.paused().is_none() {
            continue;
        }
        if let Err(code) = ctx.set_paused(None) {
            return refused(code);
        }
        tracing::warn!(org = %ctx.slug, "resumed at the machine");
        resumed.push(ctx.slug.clone());
    }
    json!({ "ok": true, "resumed": resumed })
}

/// A capability probe as doctor reads it: lists and counts, never content.
fn probe_json(probe: &bma_capability::Probe) -> Value {
    json!({
        "sandbox": probe.sandbox, "adapters": probe.adapters, "runtimes": probe.runtimes,
        "mcp_runners": probe.mcp_runners, "db": probe.db, "runs_active": probe.runs_active,
        "mcp_active": probe.mcp_active, "handles_bytes": probe.handles_bytes,
    })
}

/// The socket's `doctor` answer: per enrolment its files, tunnel, token, skew, marks, pause and
/// the merged capability probe; the enrolments that did not open, with their codes.
#[must_use]
pub fn doctor(
    enrolments: &[Arc<EnrolmentCtx>],
    failed: &[(String, Code)],
    store: Option<crate::keystore::StoreKind>,
    runs: usize,
) -> Value {
    let rows: Vec<Value> = enrolments
        .iter()
        .map(|ctx| {
            let gate = ctx.trust().gate();
            let marks = bma_egress::LocalMarks::load(&ctx.dirs.enrolment);
            let grants = if bma_egress::Grants::load(&ctx.dirs.enrolment).unreadable() {
                "unreadable"
            } else {
                "ok"
            };
            json!({
                "org": ctx.slug,
                "tunnel": crate::tunnel::state_word(ctx),
                "token_error": ctx.tokens().last_error().map(Code::as_str),
                "skew_ms": ctx.link.skew_ms(),
                "messages": ctx.link.messages(),
                "pins": if gate.pins().is_some() { "ok" } else { "tampered" },
                "gates": if gate.gates().is_some() { "ok" } else { "tampered" },
                // `unreadable`: unsealed, tampered or put back from an older copy (`bma_egress::seal`).
                "local_marks": format!("{:?}", marks.loaded()).to_lowercase(),
                "grants": grants,
                "dropped_frames": ctx.drops.total(),
                "capabilities": ctx.capabilities().iter().map(|b| b.registration.name).collect::<Vec<_>>(),
                "paused": ctx.paused(),
                "probe": probe_json(&crate::hello::probe(ctx)),
            })
        })
        .collect();
    json!({
        "ok": true,
        "version": crate::hello::HELPER_VERSION,
        "keystore": store.map(crate::keystore::StoreKind::as_str),
        "core_limit": crate::harden::core_limit(),
        "runs": runs,
        "enrolments": rows,
        "failed": failed.iter().map(|(slug, code)| json!({ "org": slug, "code": code.as_str() })).collect::<Vec<_>>(),
    })
}
