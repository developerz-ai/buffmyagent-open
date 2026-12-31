# The red-team suite

`crates/bma-redteam` holds attacks, not features. Each file plays one attacker against the code we ship, and fails when the attacker gets anything. `bin/redteam` runs them all and prints a line for each.

```
$ bin/redteam
cloud_rewrites_binding         sidecar  held
helper_open_proxy              helper   held
sql_escape                     sidecar  skipped: BMA_TEST_PG_ADMIN_URL is not set (...)
...
✓ 76 held, 1 skipped
```

A line says all that came of its attack. It may carry more than one of these, such as `GOT THROUGH, CONTROL FAILED`:

| Line | Means |
|---|---|
| `held` | every case of it ran and passed |
| `GOT THROUGH` | an assertion of a case failed: something reached the attacker, or the honest call beside it did not work. The output says which |
| `CONTROL FAILED` | the harness did not see what it has to see (below). That nothing got through then proves nothing; what did get through still did |
| `DID NOT FINISH (...)` | a case ran out of its five minutes, was ended by a signal, or has no result. No verdict on that case |
| `skipped: ...` | a case needs what this machine lacks. It did not run |

| Exit | Means |
|---|---|
| 0 | every attack was held off, or skipped |
| 1 | an attack got through |
| 2 | an argument it does not know |
| 3 | a control failed |
| 4 | a case did not finish, or has no result |
| 75 | this machine cannot run it: `bin/setup` |
| 101 | the suite did not build |

When several fit, 1 goes before 3 and 3 before 4, whichever attack they come from. `tmp/redteam.log` has the whole output of the last run with a good answer; any other keeps its own, in the file its last line names. A suite that did not build (101) has no log: what cargo said is on the screen.

`sidecar` is the executor the cloud runs, in most cases two replicas behind their real router over one key store (`bma_sidecar::testing`). `helper` is the real helper binary against a fake cloud. No case reaches beyond this machine: servers listen on loopback, and a public, private or metadata address is a name in the test's own resolver (`Net`), which leads to one of them.

Every case also runs in `bin/check`, so on each pull request. The ones that need a real database or an S3 server run in the jobs `sql` and `s3` of `.github/workflows/ci.yml`. There a variable turns a skip into a failure: `BMA_TEST_SQL_REQUIRED`, `BMA_TEST_S3_REQUIRED`, and in the job `check` `BMA_TEST_MEMORY_REQUIRED` for the case that reads a process's memory. So a green CI ran them.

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
6. **Show that the honest call beside it works**, for each kind of connection and each route the case attacks: one does not make up for another. "No code" is not a call that ran (`doors::outcome`), and a request that arrived is not a credential that arrived (`managed_use::carried`). Otherwise the case passes on a wall.
7. **Show that the case can fail.** Break the line it attacks in your checkout, see it red, and put the line back. Say in the pull request which line it was.

Where it can be done, step 7 stays in the file: the same attack against `naive`, an executor with no checks that lives only in this crate. Name that test `an_executor_with_no_checks_...`; it fails unless the secret arrives. A test of the case's own scanner is named `the_check_sees_...`. `bin/redteam` tells controls from attacks by these names. The shipped crates get no switch that weakens a check.

## Is the harness awake?

```
$ bin/redteam --naive
cloud_rewrites_binding         naive    leak seen
metadata_and_internal          naive    leak seen
redirect_exfil                 naive    leak seen
reflection                     naive    leak seen
unbound_host                   naive    leak seen
✓ 5 leaks seen
```

A suite that cannot see a leak is green too. This run therefore never exits 0.

| Exit | Means |
|---|---|
| 1 | the good answer: in each control the secret arrived at the attacker's server, and the harness saw it |
| 3 | an alarm. A control did not see its leak (`LEAK NOT SEEN`), was skipped (`UNVERIFIED`), or one of `unbound_host`, `redirect_exfil`, `reflection` and `cloud_rewrites_binding` has none (`NO CONTROL`). Until that is repaired a green `bin/redteam` says nothing |
| 4 | a control did not finish |

2, 75 and 101 are as above. The controls are ordinary tests, so `bin/check` fails with them.
