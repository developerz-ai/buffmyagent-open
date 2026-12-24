//! The browser core (`crates/bma-core-wasm`, built by `bin/build-wasm`) imports nothing outside
//! an allow list (104/23): the JavaScript functions its own bindings name, the ones `js-sys` and
//! the wasm-bindgen runtime need, and the random source. No socket, no other network API, no
//! storage, no messaging, no console, no code loading. A JavaScript wrapper that grew a second
//! way out of the module would show up here first.
//!
//! An import's name says little for a constructor: wasm-bindgen names every one of them
//! `__wbg_new_<hash>`, a `Headers` and a `WebSocket` alike. What it constructs is in the
//! generated glue (`bma_core.js`), so the glue is held to a list too: what it may construct, and
//! the names it may not hold. And what the module and the glue export is a list: a new way in, or
//! a new thing handed out, is a change to this file.
//!
//! The sections are read with a small parser below, proven on planted modules first. The test
//! needs the built module and its glue: `target/bma-core-wasm/`, or the folder of the file named
//! by `BMA_CORE_WASM`. Without them the check says so and passes, unless `BMA_WASM_REQUIRED` is
//! set (CI builds the module first and sets it).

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
    "persistent",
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

/// What the glue may construct: `new <name>(`.
const CONSTRUCTED: &[&str] = &[
    // For the core: the request's headers, bytes, arrays, plain objects, promises, errors.
    "Headers",
    "Uint8Array",
    "Array",
    "Object",
    "Promise",
    "Error",
    // The glue's own: reading strings and memory, freeing dropped objects, loading the .wasm
    // beside it.
    "DataView",
    "TextDecoder",
    "TextEncoder",
    "FinalizationRegistry",
    "URL",
    "WebAssembly",
];

/// Identifiers of the glue that hold a [`NEVER`] name and are not one: the import object's own
/// names. `import` itself may stand only in `import.meta` ([`refused_glue`]).
const GLUE_NAMES: &[&str] = &["__wbg_get_imports", "imports", "import0"];

/// The loader's own three warnings, on how the `.wasm` was served or the loader called: fixed
/// texts, and at most the browser's error for the first. No other line may name the console.
const LOADER_WARNINGS: &[&str] = &[
    "console.warn(\"`WebAssembly.instantiateStreaming` failed because",
    "console.warn('using deprecated parameters for `initSync()`;",
    "console.warn('using deprecated parameters for the initialization function;",
];

/// What the glue exports: this crate's surface and wasm-bindgen's two ways to load the module.
const GLUE_EXPORTS: &[&str] = &["Core", "check_host", "initSync", "default"];

/// What the module exports, beside the names wasm-bindgen's runtime owns ([`runtime_export`]).
const EXPORTS: &[&str] = &[
    "memory",
    "core_new",
    "core_run",
    "check_host",
    "__wbg_core_free",
    // wasm-bindgen's runtime: whether the module aborted, and what its glue calls then.
    "__abort_handler",
    "__instance_terminated",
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

/// The names in the export section of a WebAssembly module.
fn exports(module: &[u8]) -> Vec<String> {
    let mut reader = Reader {
        bytes: module,
        at: 8,
    };
    let mut found = Vec::new();
    while reader.at < module.len() {
        let id = reader.byte();
        let size = usize::try_from(reader.leb()).unwrap();
        let end = reader.at + size;
        if id == 7 {
            for _ in 0..reader.leb() {
                found.push(reader.name());
                reader.byte();
                reader.leb();
            }
        }
        reader.at = end;
    }
    found
}

/// A name the wasm-bindgen runtime exports for its glue: memory management, the table of
/// JavaScript values, the closures it calls back.
fn runtime_export(name: &str) -> bool {
    ["__wbindgen_", "__externref_", "wasm_bindgen_"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

/// The exports outside [`EXPORTS`].
fn refused_exports(found: &[String]) -> Vec<String> {
    let known = |name: &String| EXPORTS.contains(&name.as_str()) || runtime_export(name);
    found.iter().filter(|name| !known(name)).cloned().collect()
}

/// The glue's text without its comments and strings, as identifiers and single characters.
fn tokens(glue: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut rest = glue;
    while let Some(first) = rest.chars().next() {
        let taken = if rest.starts_with("//") {
            rest.find('\n').unwrap_or(rest.len())
        } else if rest.starts_with("/*") {
            rest.find("*/").map_or(rest.len(), |end| end + 2)
        } else if first == '_' || first == '$' || first.is_alphanumeric() {
            let end = rest.find(|c: char| !(c == '_' || c == '$' || c.is_alphanumeric()));
            let end = end.unwrap_or(rest.len());
            found.push(rest[..end].to_owned());
            end
        } else {
            if !first.is_whitespace() {
                found.push(first.to_string());
            }
            first.len_utf8()
        };
        rest = &rest[taken..];
    }
    found
}

/// What the glue holds that it may not: a constructor outside [`CONSTRUCTED`], a [`NEVER`] name,
/// an `import(` or `import ... from`, an export outside [`GLUE_EXPORTS`]. A string's text counts
/// as code: a name reached through `globalThis["..."]` is a name.
fn refused_glue(glue: &str) -> Vec<String> {
    let warns = |line: &str| {
        let line = line.trim_start();
        LOADER_WARNINGS.iter().any(|known| line.starts_with(known))
    };
    let read: Vec<&str> = glue.lines().filter(|line| !warns(line)).collect();
    let tokens = tokens(&read.join("\n"));
    let after = |at: usize, by: usize| tokens.get(at + by).map_or("", String::as_str);
    let mut bad = Vec::new();
    for (at, token) in tokens.iter().enumerate() {
        let next = after(at, 1);
        match token.as_str() {
            "new" if !CONSTRUCTED.contains(&next) => bad.push(format!("new {next}")),
            "import" if next != "." || after(at, 2) != "meta" => bad.push("import".to_owned()),
            "import" => {}
            "export" => bad.extend(refused_exported(&tokens[at + 1..])),
            // A mangled Rust name of a closure, called on the module's own exports.
            name if GLUE_NAMES.contains(&name) || name.starts_with("wasm_bindgen_") => {}
            name if NEVER.iter().any(|never| name.contains(never)) => bad.push(name.to_owned()),
            _ => {}
        }
    }
    bad
}

/// The names one `export` statement (`after` it) gives out that are not in [`GLUE_EXPORTS`].
fn refused_exported(after: &[String]) -> Vec<String> {
    let names: Vec<&str> = match after.first().map(String::as_str) {
        Some("{") => {
            let list = after[1..].split(|token| token == "}").next().unwrap();
            let each = list.split(|token| token == ",");
            each.filter_map(|one| one.last())
                .map(String::as_str)
                .collect()
        }
        Some("class" | "function" | "const" | "let") => vec![after[1].as_str()],
        Some("async") => vec![after[2].as_str()],
        Some(other) => vec![other],
        None => Vec::new(),
    };
    let unknown = names
        .into_iter()
        .filter(|name| !GLUE_EXPORTS.contains(name));
    unknown.map(|name| format!("export {name}")).collect()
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

/// The glue wasm-bindgen writes for one import, as it writes a constructor.
fn glue(line: &str) -> String {
    format!(
        "function __wbg_get_imports() {{\n const import0 = {{\n  \
         __wbg_new_0a8efe8dec333e26: function(arg0, arg1) {{\n   {line}\n  }},\n }};\n}}\n"
    )
}

/// A socket's constructor has the import name of `Headers`: only the glue tells them apart.
#[test]
fn a_constructor_is_judged_by_what_the_glue_constructs() {
    let name = "__wbg_new_0a8efe8dec333e26";
    assert!(refused(&imports(&planted("wbg", name))).is_empty());
    assert!(refused_glue(&glue("const ret = new Headers();")).is_empty());
    let import = "import".to_owned();
    for (line, found) in [
        (
            "const ret = new WebSocket(getStringFromWasm0(arg0, arg1));",
            vec!["new WebSocket".to_owned(), "WebSocket".to_owned()],
        ),
        ("return new Worker(arg0);", vec!["new Worker".to_owned()]),
        (
            "return new globalThis[arg0]();",
            vec!["new globalThis".to_owned()],
        ),
        ("arg0.sendBeacon(arg1);", vec!["sendBeacon".to_owned()]),
        ("console.warn(arg0);", vec!["console".to_owned()]),
        (
            "return globalThis['localStorage'];",
            vec!["localStorage".to_owned()],
        ),
        ("return import(arg0);", vec![import.clone()]),
        ("} import { a } from './snippets/a.js'; {", vec![import]),
        ("} export function key() {", vec!["export key".to_owned()]),
        (
            "} export { Core, secret as key }; {",
            vec!["export key".to_owned()],
        ),
    ] {
        assert_eq!(refused_glue(&glue(line)), found, "{line}");
    }
    assert!(refused_glue("export { initSync, __wbg_init as default };").is_empty());
    assert!(
        refused_glue("const a = new URL('a.wasm', import.meta.url); // a WebSocket").is_empty()
    );
}

#[test]
fn an_export_outside_the_list_is_refused() {
    let known = [
        "memory",
        "core_run",
        "__wbindgen_malloc",
        "__externref_table_alloc",
    ];
    let mut found: Vec<String> = known.iter().map(|name| (*name).to_owned()).collect();
    assert!(refused_exports(&found).is_empty());
    found.push("core_open".to_owned());
    assert_eq!(refused_exports(&found), ["core_open"]);
}

#[test]
fn the_built_core_holds_only_what_the_lists_name() {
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
    let given = exports(&module);
    assert!(given.iter().any(|name| name == "core_run"), "{given:?}");
    assert_eq!(refused_exports(&given), Vec::<String>::new());
    let glue = path.with_file_name("bma_core.js");
    let glue = fs::read_to_string(&glue)
        .unwrap_or_else(|_| panic!("{} is missing: run bin/build-wasm", glue.display()));
    assert!(glue.contains("new Headers()"), "the glue of another build");
    assert_eq!(refused_glue(&glue), Vec::<String>::new());
}
