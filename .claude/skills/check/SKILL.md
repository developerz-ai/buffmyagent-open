---
name: check
description: Run bin/check, read its verdict and fix what is red, exit 75 and a failure on one system included. Use before a commit, when the gate or CI is red, or when work needs its verdict.
---

`bin/check` is the gate, and CI runs the same script. Run it once, before the commit, with a target directory of your own (`CLAUDE.md`, "Disk and build cache"). While you work: `bin/dev --check`, `bin/test -p <crate>`, `bin/test --test <file>`.

| Exit | Means | Do |
|---|---|---|
| 0 | green | commit |
| 75 | the environment could not run it: no verdict on your change | `bin/setup`, then again. Never report it as red or green |
| other | your change is red | read the last `→` line: it names the part that failed |

| Part | Red means | Fix |
|---|---|---|
| format | rustfmt | `cargo fmt -p <crate>` |
| lints | a warning is an error | the code. An `#[allow]` needs a reason beside it, and `clippy::disallowed_methods` only in the files `clippy.toml` names |
| supply chain | license, advisory, banned crate or source | another dependency, or a maintainer's decision in `deny.toml`. Never an ignore of your own |
| tests | a test, or a rule over the whole tree in `tests/*.rs` | the cause. A rule names its file and what it holds |
| vectors | a copied vector was edited | undo the edit: vectors come from the app with `bin/vectors <checkout>` |

Red in CI on one system alone:

- Windows: a child process with an empty environment needs `SystemRoot`; a path has `\`; a link may be checked out as a text file.
- macOS: two processes may hold one port on different addresses.
- A draft runs Linux alone. The label `all-os` adds the other two.
- `wasm`, `sql` and `s3` are jobs of their own: `bin/wasm`, and the commands and variables in `.github/workflows/ci.yml`.

Never make it green by a longer limit, a skipped test, a wider allow list or a weaker assertion. When a rule is wrong, say so in the pull request.
