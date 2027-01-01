# bma-update

The signed update client (105/16). The rules are in the root [CLAUDE.md](../../CLAUDE.md). How a release is signed and by whom: [release/README.md](../../release/README.md).

- An update channel runs code on every machine that listens to it. The trust is one key, compiled in from `release/keys/root.pub` and named nowhere else. No setting, message or file replaces it. A build for `stable` or `beta` without it does not compile; any other build takes no release.
- The chain is one function, `verify::chain`, and its order is the table in `verify.rs`. A new rule is a row there, a `Refused`, a case in `tests/verify.rs` that fails without it, and the same rule in `install/install.sh` and `install/install.ps1` with a case in `install/tests/`. A rule that needs memory (`serial`, `signed_at`) goes by `update.json`, for the scripts too; a machine without a helper has none.
- The signature format is OpenSSH's, because `ssh-keygen` is what a fresh machine has. The namespace says which file a signature is for.
- `update.check` is "look now". Its body is never read (`tests/cloud_cannot_update.rs`).
- What was true at the look may not be at the rename: a day and a download lie between. Whatever `trial.rs` or `keep_up.rs` goes by then is asked again (`tests/while_it_waits.rs`).
- A new version is tried before it is put in place (`trial.rs`), so the program at the installed path is always one that worked. `install_untried` is the one exception: a person asks for an update while nothing is connected. Never write to that path but by `swap`.
- What an old version relies on in a new one: `version`, `self-test --without-daemon`, `run --trial`, its line `online`, and that it stops when its standard input closes. Changing one of these strands every installed helper.
- Tests make their keys and sign at run time (`tests/support/signed.rs`). No key, public or private, is in a test.
- The whole of it with the real program, killed at each step: `bins/helper/tests/update.rs`; with a service: `bins/helper/tests/service.rs`.
