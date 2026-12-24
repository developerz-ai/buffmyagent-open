---
description: Bump a dependency in developerz-ai/buffmyagent-open. Read the changelog, take a minor freely and a major as its own change, adapt the code or close the bump as cannot adapt. Use for bump, upgrade, update a dependency, a dependency bot pull request.
argument-hint: <the package, or the dependency pull request>
allowed-tools: Read, Write, Edit, Glob, Grep, Bash
---

# /dependency-bump: move a dependency in developerz-ai/buffmyagent-open

> Workflow command, established by the developerz.ai maintainer agent for the maintainers of this repository. Correct it in place;
> setup never overwrites a command that exists.

**A version bump is a code change written by someone else.** Read what changed before
you accept it, and keep a breaking upgrade apart from the routine ones.

## Dependency

$ARGUMENTS

## Steps

1. **Read the changelog first**, for every version between the old and the new: removed
   or renamed APIs, changed defaults, new peer requirements, dropped runtime versions,
   security fixes. Semver is a claim, not a guarantee, and a `0.x` minor is a major.
2. A release younger than 14 days waits, unless it fixes a published advisory that
   affects this repo: that one ships now.
3. The latest patch and minor: take them once the gate is green. A major is its own
   change: one dependency, one pull request, the code adapted to the new API in it and the
   migration notes linked in its body.
4. Move it with the package manager, never by hand in the lockfile. Then `bin/setup`,
   which is `cargo fetch && (cd 'tests/conformance/app' && bun install)`, and `bin/check`, which is `cargo clippy --workspace -- -D warnings && cargo test --workspace && (cd 'tests/conformance/app' && bun test)`.
5. Red? Read which check failed and why; the base branch red on the same check is not
   the bump's failure. Adapt the code, minimally, from the upstream migration guide: call
   sites, types, test fixtures. In a grouped update, pin back the one package that cannot
   adapt and keep the rest, saying why.
6. It cannot adapt (the API is gone with no replacement, or the fix needs an upstream
   change)? Close it as cannot adapt, with the reason and the upstream issue. Never leave
   a red bump open.
7. Remove a dependency nothing imports any more. The pull request names the old and new
   versions, the changes you checked, and the verification you ran.

## Standards

- [Dependency updates](https://github.com/developerz-ai/gold-standards-in-ai/blob/main/docs/developer-experience/dependency-updates.md): why routine updates wait 14 days and a security fix does not.
