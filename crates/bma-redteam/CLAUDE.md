# bma-redteam

Test support and cases only: each attack, judged by what the attacker received. The rules are in the root [CLAUDE.md](../../CLAUDE.md).

## The real helper

- Red-team cases against the real helper binary, built a second time from `bins/helper/src/main.rs` (`tests/bin_deps.rs` keeps its dependencies equal): 105/18's open proxy, cross user, cloud-marked local and fallback leak.
- 104/17 adds the broker's cases here.

## The executor, the managed vault, the sealed forms

- Test support and cases only.
- Slice 17's suite against the executor (`unbound_host`, `redirect_exfil`, `sql_host` and `handle_cross_org` through the sidecar's router, the first two also against `naive`, an executor with no checks that must leak; `pool_never_crosses`, the `proxy_` family over `tests/proxy_support/`), and the managed vault's (104/25): 22 `tests/managed_*.rs` files, a compromised app against two sidecar replicas, each case in a module named after its file so `cargo test -p bma-redteam managed_` runs the family.
- And the sealed forms' (104/27): 11 `tests/form_*.rs` files, two of them over presigned links (`cargo test -p bma-redteam form_`).
- `tests/gate_probe/` puts the helper's gate and the sidecar's side by side.
