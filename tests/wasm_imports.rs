//! The browser core (`crates/bma-core-wasm`, built by `bin/build-wasm`) imports nothing outside
//! an allow list (104/23): the JavaScript functions its own bindings name, the ones `js-sys` and
//! the wasm-bindgen runtime need, and the random source. No socket, no other network API, no
//! storage, no messaging, no console, no code loading. A JavaScript wrapper that grew a second
//! way out of the module would show up here first.
//!
//! The import section is read with a small parser below, proven on planted modules first. The
//! test needs the built module: `target/bma-core-wasm/bma_core_bg.wasm`, or the file named by
//! `BMA_CORE_WASM`. Without it the check says so and passes, unless `BMA_WASM_REQUIRED` is set
//! (CI builds the module first and sets it).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout
)]

use std::fs;
use std::path::PathBuf;

/// Import names, without wasm-bindgen's hash suffix, that the module may have.
const ALLOWED: &[&str] = &[
    // This crate's bindings: the host, fetch, AbortSignal.timeout, Headers, the response and its
    // stream reader (src/host.rs, src/fetch_transport.rs).
    "now",
    "deriveBits",
    "nonces",
    "has",
    "put",
    "fetch",
    "timeout",
    "new",
    "append",
    "type",
    "status",
    "headers",
    "body",
    "getReader",
    "read",
    "cancel",
    // js-sys and the wasm-bindgen runtime: typed arrays, arrays, Reflect, iteration, promises,
    // errors, closures, the global object.
    "new_typed",
    "new_from_slice",
    "prototypesetcall",
    "length",
    "fill",
    "push",
    "get",
    "set",
    "call",
    "iterator",
    "next",
    "done",
    "value",
    "then",
    "resolve",
    "queueMicrotask",
    "Error",
    "_wbg_cb_unref",
    "static_accessor_GLOBAL",
    "static_accessor_GLOBAL_THIS",
    "static_accessor_SELF",
    "static_accessor_WINDOW",
    // getrandom (wasm_js), should a path that draws random bytes be linked: the only source.
    "crypto",
    "getRandomValues",
];

/// Substrings no import name may hold, whatever the allow list says (case matters: the runtime's
/// own `__wbindgen_is_function` is not the `Function` constructor).
const NEVER: &[&str] = &[
    "socket",
    "Socket",
    "XMLHttpRequest",
    "EventSource",
    "sendBeacon",
    "WebTransport",
    "RTCPeer",
    "postMessage",
    "BroadcastChannel",
    "console",
    "eval",
    "Function",
    "importScripts",
    "import",
    "localStorage",
    "sessionStorage",
    "indexedDB",
    "caches",
    "chrome",
    "browser",
    "document",
    "cookie",
];

/// One import: module, name, and its kind (0 function, 1 table, 2 memory, 3 global, 4 tag).
#[derive(Debug, PartialEq, Eq)]
struct Import {
    module: String,
    name: String,
    kind: u8,
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn byte(&mut self) -> u8 {
        let byte = self.bytes[self.at];
        self.at += 1;
        byte
    }

    fn leb(&mut self) -> u64 {
        let (mut value, mut shift) = (0u64, 0);
        loop {
            let byte = self.byte();
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return value;
            }
            shift += 7;
            assert!(shift < 64, "LEB128 too long");
        }
    }

    fn name(&mut self) -> String {
        let len = usize::try_from(self.leb()).unwrap();
        let text = std::str::from_utf8(&self.bytes[self.at..self.at + len]).unwrap();
        self.at += len;
        text.to_owned()
    }

    fn limits(&mut self) {
        let flags = self.byte();
        self.leb();
        if flags & 1 == 1 {
            self.leb();
        }
    }
}

/// The import section of a WebAssembly module.
fn imports(module: &[u8]) -> Vec<Import> {
    assert_eq!(
        &module[..8],
        b"\0asm\x01\0\0\0",
        "not a WebAssembly 1 module"
    );
    let mut reader = Reader {
        bytes: module,
        at: 8,
    };
    let mut found = Vec::new();
    while reader.at < module.len() {
        let id = reader.byte();
        let size = usize::try_from(reader.leb()).unwrap();
        let end = reader.at + size;
        if id == 2 {
            for _ in 0..reader.leb() {
                let (module, name) = (reader.name(), reader.name());
                let kind = reader.byte();
                match kind {
                    0 => drop(reader.leb()),
                    1 => {
                        reader.byte();
                        reader.limits();
                    }
                    2 => reader.limits(),
                    3 => drop((reader.byte(), reader.byte())),
                    4 => drop((reader.byte(), reader.leb())),
                    other => panic!("unknown import kind {other}"),
                }
                found.push(Import { module, name, kind });
            }
        }
        reader.at = end;
    }
    found
}

/// `__wbg_<name>_<hash>` as `<name>`; `__wbindgen_*` runtime intrinsics as themselves.
fn bare(name: &str) -> &str {
    let Some(rest) = name.strip_prefix("__wbg_") else {
        return name;
    };
    match rest.rsplit_once('_') {
        Some((stem, hash)) if hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit()) => {
            stem
        }
        _ => rest,
    }
}

/// The imports outside the allow list, or holding a name that is never allowed.
fn refused(found: &[Import]) -> Vec<String> {
    found
        .iter()
        .filter(|import| {
            let name = bare(&import.name);
            let intrinsic = name.starts_with("__wbindgen_");
            let never = NEVER.iter().any(|bad| name.contains(bad));
            never || !(intrinsic || ALLOWED.contains(&name))
        })
        .map(|import| format!("{}.{}", import.module, import.name))
        .collect()
}

/// A module with one function import `module.name` of type 0.
fn planted(module: &str, name: &str) -> Vec<u8> {
    let mut entry = vec![1];
    for text in [module, name] {
        entry.push(u8::try_from(text.len()).unwrap());
        entry.extend_from_slice(text.as_bytes());
    }
    entry.extend_from_slice(&[0, 0]);
    let types = [1, 4, 1, 0x60, 0, 0];
    let mut out = b"\0asm\x01\0\0\0".to_vec();
    out.extend_from_slice(&types);
    out.extend_from_slice(&[2, u8::try_from(entry.len()).unwrap()]);
    out.extend_from_slice(&entry);
    out
}

#[test]
fn the_rule_refuses_planted_socket_and_storage_imports() {
    for bad in [
        "__wbg_new_WebSocket_0123456789abcdef",
        "__wbg_send_0123456789abcdef",
        "__wbg_postMessage_0123456789abcdef",
        "__wbg_log_0123456789abcdef",
        "__wbg_localStorage_0123456789abcdef",
    ] {
        let found = imports(&planted("wbg", bad));
        assert_eq!(found.len(), 1);
        assert_eq!(refused(&found), vec![format!("wbg.{bad}")], "{bad}");
    }
    let fine = imports(&planted("wbg", "__wbg_fetch_0123456789abcdef"));
    assert_eq!(fine[0].name, "__wbg_fetch_0123456789abcdef");
    assert!(refused(&fine).is_empty());
    assert!(refused(&imports(&planted("wbg", "__wbindgen_throw"))).is_empty());
}

#[test]
fn the_built_core_imports_only_what_the_allow_list_names() {
    let path = std::env::var_os("BMA_CORE_WASM").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/bma-core-wasm/bma_core_bg.wasm"),
        PathBuf::from,
    );
    let Ok(module) = fs::read(&path) else {
        assert!(
            std::env::var_os("BMA_WASM_REQUIRED").is_none(),
            "{} is missing: run bin/build-wasm first",
            path.display()
        );
        println!(
            "skipped: {} is missing (bin/build-wasm builds it)",
            path.display()
        );
        return;
    };
    let found = imports(&module);
    assert!(!found.is_empty(), "a core with no import cannot call fetch");
    assert!(
        found.iter().any(|import| bare(&import.name) == "fetch"),
        "the core must reach the network through fetch"
    );
    assert_eq!(refused(&found), Vec::<String>::new());
}
