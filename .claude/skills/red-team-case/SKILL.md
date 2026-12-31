---
name: red-team-case
description: Write an attack as a test in crates/bma-redteam. Use when a change touches where a secret goes, what a gate lets through, who may reach a handle, a pool or a proxy, or when a security bug is fixed.
---

A case proves that an attacker gets nothing, by what the attacker's server saw. An error code alone proves nothing.

1. State three things in the file's header, as the cases there do: what the attacker controls, what the executor must refuse, and the evidence.
2. Pick the family. Its prefix is the file name, and the cases sit in a module named after the file, so `cargo test -p bma-redteam <prefix>` runs it.

   | Prefix | Attacker | Copy |
   |---|---|---|
   | none | an agent, or an app that rewrites the call | `tests/unbound_host.rs`, `tests/redirect_exfil.rs` |
   | `managed_` | an app that holds the bearer, every envelope and any order of calls, on two replicas | `tests/managed_cross_org.rs` |
   | `form_` | the same, against a sealed form | `tests/form_plain_swap.rs` |
   | `proxy_` | a proxy, or whoever stands behind it | `tests/proxy_redirects.rs` |
   | `helper_` | another user of the machine, or the cloud, against the real helper binary | `tests/helper_cross_user.rs` |

3. Seal `canary(n)`, a plain word. Assert on the peer: connections, bytes, headers. `answers::post_clean` also proves that no answer holds the canary in any encoding.
4. Show that the attack is real. Run it against `naive`, the executor with no checks, in a test named `an_executor_with_no_checks_…` (`bin/redteam --naive` runs those), and fail unless the secret arrives there. Where `naive` cannot stand in, break the check in your checkout, see the case red, and undo it.
5. Show that the case is not a wall: for each kind of connection and each route, the honest call beside it works (`doors::outcome`) and carries the value (`managed_use::carried`).
6. A URL form that slipped through belongs in `crates/bma-broker/tests/support/unbound_hosts.json`: every executor and the browser core read that list.
7. Something two cases need goes into `src/`, one topic a file. A case with a real database or S3 server also gets its line in `.github/workflows/ci.yml`.

The whole of it, and when a change has to bring an attack: `docs/redteam.md`.

This repository is public. Until a hole is fixed and released, its case, its branch name and its pull request do not describe it: `SECURITY.md` says who to tell. Use `example.com`, never a real host or value.
