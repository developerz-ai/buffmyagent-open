# The red-team suite

`crates/bma-redteam` holds attacks, not features. Each file plays one attacker against the code we ship, and fails when the attacker gets anything. `bin/redteam` runs them all and prints a line for each.

```
$ bin/redteam
cloud_rewrites_binding         sidecar  held
helper_open_proxy              helper   held
sql_escape                     sidecar  skipped: BMA_TEST_PG_ADMIN_URL is not set (...)
...
```

| Exit | Means |
|---|---|
| 0 | every attack was held off. Read the `skipped` lines: they were not run |
| 1 | an attack got through. The output of its test is in `tmp/redteam.log` |
| 75 | this machine cannot run it: `bin/setup` |

`sidecar` is the executor the cloud runs, in most cases two replicas behind their real router over one key store (`bma_sidecar::testing`). `helper` is the real helper binary against a fake cloud. No case reaches beyond this machine: servers listen on loopback, and a public, private or metadata address is a name in the test's own resolver (`Net`), which leads to one of them.

Every case also runs in `bin/check`, so on each pull request. The ones that need a real database or an S3 server run in the jobs `sql` and `s3` of `.github/workflows/ci.yml`.

## The rule

**A new refusal code or a new connector kind brings its attack in the same pull request.** So does a new route of the sidecar, a new place a credential is written to, and a new way to give a call its host. A code nobody has tried to get past is a claim. The review asks for the file.

A security bug that was fixed brings its attack too, but only once the fix is released: this repository is public, and a red case is a description. Tell us first, as [`SECURITY.md`](../SECURITY.md) says.

Whoever builds a defence does not write its attack, and does not loosen one to get a change through. An attack that is wrong is changed in a pull request of its own that says why.

## Adding an attack

1. **One file in `crates/bma-redteam/tests/`, named after the attack**, its cases in a module of the same name. The prefix is the family: `managed_`, `form_`, `proxy_`, `helper_`, or none. `.claude/skills/red-team-case` says which file to copy for each.
2. **Look first whether it is there.** `grep -rn '^//! Attack' crates/bma-redteam/tests` lists them, and the tests of `bma-broker`, `bma-exec` and `bma-vault` hold many rules one by one. A case here is about the whole way through. Point to the others in the header instead of repeating them.
3. **Start the file with three things**: what the attacker controls, what must happen instead, and the evidence.
4. **Seal a canary** (`canary(n)`: plain words, never something that looks like a key).
5. **Judge by what the attacker received**, not by the refusal's code: connections, bytes and headers at its server, rows in the database, the memory or the log. Check the code after that. `answers::post_clean` scans each answer for the canary in every encoding.
6. **Show that the honest call beside it works** and carries the value. Otherwise the case passes on a wall.
7. **Show that the case can fail.** Break the line it attacks in your checkout, see it red, and put the line back. Say in the pull request which line it was.

Where it can be done, step 7 stays in the file: the same attack against `naive`, an executor with no checks that lives only in this crate. Name that test `an_executor_with_no_checks_...`; it fails unless the secret arrives. The shipped crates get no switch that weakens a check.

## Is the harness awake?

```
$ bin/redteam --naive
cloud_rewrites_binding         naive    GOT THROUGH
metadata_and_internal          naive    GOT THROUGH
redirect_exfil                 naive    GOT THROUGH
reflection                     naive    GOT THROUGH
unbound_host                   naive    GOT THROUGH
```

A suite that cannot see a leak is green too. This run therefore never exits 0. Exit 1 is the good answer: the secret arrived at the attacker's server, and the harness saw it. Exit 3 is an alarm: one of `unbound_host`, `redirect_exfil`, `reflection` and `cloud_rewrites_binding` did not see it, and until that is repaired a green `bin/redteam` says nothing. These controls are ordinary tests, so `bin/check` fails with them.
