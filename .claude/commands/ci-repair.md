---
description: Repair red, flaky or slow CI in developerz-ai/buffmyagent-open. Classify the failure from its log, fix the cause it names, never weaken a check. Use for CI is red, fix CI, flaky test, slow CI.
argument-hint: <the failing run, job or check>
allowed-tools: Read, Write, Edit, Glob, Grep, Bash
---

# /ci-repair: make CI in developerz-ai/buffmyagent-open green, honest and fast

> Workflow command, established by the developerz.ai maintainer agent for the maintainers of this repository. Correct it in place;
> setup never overwrites a command that exists.

**A red default branch is a work order:** every pull request behind it is blocked or
lying. Read the failure before you change anything, and fix the cause the log names.

## Failure

$ARGUMENTS

## Steps

1. Read the failing job's log from the FIRST error, not the last line.
2. Classify it, from the evidence in the table below. Never guess the kind.
3. The base branch red on the same check? Then the failure is not this change: say so,
   and fix the base first.
4. Reproduce with `bin/check`, which is `cargo clippy --workspace -- -D warnings && cargo test --workspace && (cd 'tests/conformance/app' && bun test)`: the gate CI runs. Red
   only in CI? Compare the environment: versions, env vars, file system case, parallelism,
   timezone.
5. One cause per fix. A change that "fixes CI" by touching six things hides which one mattered.
6. Never disable a test, skip a job, lower a threshold, add `|| true` or retry until green.
   A check that is wrong is fixed in its own change, with the reason.
7. Slow CI: measure job durations before and after from the CI's own timing, and put both
   numbers in the pull request. The levers: cache dependencies keyed on the lockfile and
   build outputs on their inputs, run independent jobs in parallel, run only what the
   change affects, and the cheapest checks (format, lint, types) first.

## The three kinds of red

| Kind | Evidence | Fix |
|---|---|---|
| Real failure | the log points at code: a test, a type or a lint rule | fix the code, with the failing test first |
| Flake | the same test passes and fails on the same commit (a rerun on that commit, or its history) | fix the nondeterminism (time, ordering, shared state, network, a race), or quarantine it with a tracked issue |
| Infrastructure crash | the log ends without a test result: the runner died, a cache restore or a registry failed, the job hit its time limit | fix the pipeline (a pin, a cache key, a timeout, a service health check), not the code |

## Standards

- [AI-first CI/CD](https://github.com/developerz-ai/gold-standards-in-ai/blob/main/docs/developer-experience/ai-first-cicd.md): one gate in two places, never push red, failures readable by the agent that caused them.
- [Smart builds](https://github.com/developerz-ai/gold-standards-in-ai/blob/main/docs/developer-experience/smart-builds.md): change detection and caching, and what must never be skipped.
