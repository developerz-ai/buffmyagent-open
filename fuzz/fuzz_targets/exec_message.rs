//! Bytes as an `ExecRequest` (104/09), through the executor's strict parse, and the request of
//! its kind (`http` or `sql`) through that kind's strict shape.
//!
//! Asserts: no panic; no single allocation and no live total over 64 MiB (a counting global
//! allocator aborts the run); an unknown field is refused: a field added to any object of an
//! accepted message turns it into a refusal.

#![no_main]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use bma_exec::message::{HttpRequest, SqlRequest};
use bma_exec::parse;
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

const LIMIT: usize = 64 * 1024 * 1024;

/// The system allocator, counting: any allocation over [`LIMIT`], or more than [`LIMIT`] live at
/// once, aborts, and libFuzzer keeps the input.
struct Capped;

static LIVE: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Capped {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
        if layout.size() > LIMIT || live > LIMIT {
            std::process::abort();
        }
        // SAFETY: the caller's layout, passed on unchanged.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: `ptr` came from `alloc` with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Capped = Capped;

/// The paths of the objects whose fields the strict shapes declare; `request`, `approval`,
/// `bulk`, `egress` and `proxy` are opaque here.
fn strict_objects(message: &Value) -> Vec<Vec<String>> {
    let mut paths = vec![vec![]];
    for key in ["project", "actor", "connection", "limits", "consent"] {
        paths.push(vec![key.to_owned()]);
    }
    for key in ["scope", "secret"] {
        paths.push(vec!["connection".to_owned(), key.to_owned()]);
    }
    if let Some(items) = message.get("items").and_then(Value::as_array) {
        paths.extend((0..items.len()).map(|i| vec!["items".to_owned(), i.to_string()]));
    }
    paths
}

fn object_at<'a>(
    value: &'a mut Value,
    path: &[String],
) -> Option<&'a mut serde_json::Map<String, Value>> {
    let mut at = value;
    for key in path {
        at = match at {
            Value::Array(items) => items.get_mut(key.parse::<usize>().ok()?)?,
            Value::Object(map) => map.get_mut(key)?,
            _ => return None,
        };
    }
    at.as_object_mut()
}

fn with_unknown(value: &Value, path: &[String]) -> Option<Value> {
    let mut changed = value.clone();
    let object = object_at(&mut changed, path)?;
    if object.contains_key("x_fuzz_unknown") {
        return None;
    }
    object.insert("x_fuzz_unknown".to_owned(), Value::Bool(true));
    Some(changed)
}

fuzz_target!(|data: &[u8]| {
    let Ok(request) = parse(data) else {
        return;
    };
    let message: Value = serde_json::from_slice(data).expect("parse read it as JSON");
    for path in strict_objects(&message) {
        if let Some(changed) = with_unknown(&message, &path) {
            let bytes = serde_json::to_vec(&changed).expect("json");
            assert!(
                parse(&bytes).is_err(),
                "an unknown field at {path:?} was accepted"
            );
        }
    }
    for shape in 0..2 {
        let accepted = match shape {
            0 => serde_json::from_value::<HttpRequest>(request.request.clone()).is_ok(),
            _ => serde_json::from_value::<SqlRequest>(request.request.clone()).is_ok(),
        };
        if accepted && let Some(changed) = with_unknown(&request.request, &[]) {
            let refused = match shape {
                0 => serde_json::from_value::<HttpRequest>(changed).is_err(),
                _ => serde_json::from_value::<SqlRequest>(changed).is_err(),
            };
            assert!(
                refused,
                "an unknown field in the kind's request was accepted"
            );
        }
    }
});
