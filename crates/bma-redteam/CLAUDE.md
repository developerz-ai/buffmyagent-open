# bma-redteam

Test support and cases only: each attack, judged by what the attacker received. The rules are in the root [CLAUDE.md](../../CLAUDE.md).

## The real helper

- Red-team cases against the real helper binary, built a second time from `bins/helper/src/main.rs` (`tests/bin_deps.rs` keeps its dependencies equal): 105/18's open proxy, cross user, cloud-marked local and fallback leak.

## The executor, the managed vault, the sealed forms

- Test support and cases only.
- How to add an attack, and when a change must bring one: [docs/redteam.md](../../docs/redteam.md). `bin/redteam` runs them all, a line each; a case with a control against `naive`, an executor with no checks that must leak, names it `an_executor_with_no_checks_…`, and `bin/redteam --naive` runs those.
- Slice 17's suite against the executor, the files with no prefix: most through the sidecar's router; `keys_leave_memory` and `proxy_env` start themselves a second time as the process under attack; `revoked_secret_still_cached`, `cloud_adds_recipient` and `sql_escape` (real databases, CI's `sql` job) on the executor or the vault alone; `pool_never_crosses` and the `proxy_` family over `tests/proxy_support/`. And the managed vault's (104/25): 22 `tests/managed_*.rs` files, a compromised app against two sidecar replicas, each case in a module named after its file so `cargo test -p bma-redteam managed_` runs the family.
- And the sealed forms' (104/27): 11 `tests/form_*.rs` files, two of them over presigned links (`cargo test -p bma-redteam form_`).
- `tests/gate_probe/` puts the helper's gate and the sidecar's side by side.
