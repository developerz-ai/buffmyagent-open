# AI-first scorecard

> This card is the repository's own — established by the developerz.ai maintainer agent for the maintainers of this repository; each onboarding run rewrites the file whole, the latest run wins, and the same card is stored on the platform.

- Run: `run_597d2e591b984c2a80ca2d6a917fac82`
- Computed: 2026-12-24T23:37:07.347Z
- Proof: **unprovable** — `bin/check` did not run green at head on this box. Nothing in the repository’s own code was changed to force it; the excerpt below is the record.
- Score: 11 of 15 items ok

## `policy` — ok

- .dz/maintainer/maintainer.yml already present, left alone
- .dz/maintainer/reviewer.md established

## `brain` — ok

- CLAUDE.md already present, left alone

## `roster` — ok

- .claude/agents/credential-broker.md established
- .claude/agents/managed-vault.md established
- .claude/agents/approval-gates.md established

## `skills` — ok

- .claude/skills/verify-change/SKILL.md established
- .claude/skills/vectors-sync/SKILL.md established
- .claude/skills/wasm-build/SKILL.md established
- .claude/skills/sidecar-release/SKILL.md established

## `scripts` — ok

- bin/setup already present, left alone
- bin/dev already present, left alone
- bin/check already present, left alone
- bin/stop established
- down: ./bin/stop (bin)
- ./bin/setup exited 0 at head (0.4s)

## `wiring` — ok

- .mcp.json already present, left alone

## `commands` — ok

- .claude/commands/planx.md established
- .claude/commands/feature.md established
- .claude/commands/bug-sweep.md established
- .claude/commands/release.md established
- .claude/commands/ci-repair.md established
- .claude/commands/dependency-bump.md established

## `access` — gap

- landed 2 of 11 asked: SENTRY_ACCESS_TOKEN, SENTRY_HOST
- still missing: BROKER_KEYS_PROJECT, BROKER_KEYS_LOCATION, BROKER_KEYS_KEY_RING, BROKER_KEYS_KEY, BROKER_KEYS_BUCKET, BROKER_KEYS_AUDIENCE, BROKER_KEYS_TOKEN_FILE, BROKER_KEYS_IMPERSONATE, BROKER_KEYS_OBJECT_PREFIX

## `layout` — gap

- migration to the house layout filed as tasks
- packages/bma-approval: 1 move(s) planned as one task
- packages/bma-broker: 1 move(s) planned as one task
- packages/bma-canon: 1 move(s) planned as one task
- packages/bma-capability: 1 move(s) planned as one task
- packages/bma-cli: 1 move(s) planned as one task
- packages/bma-control: 1 move(s) planned as one task
- …and 21 more

## `smoke_test` — unprovable

- tests/workspace_policy.rs in the repository
- ./bin/check at head: red, exit 1 (6.8s)

## `env_example` — ok

- .env.example established

## `agents_md` — ok

- AGENTS.md already present, left alone

## `per_workspace_brains` — ok

- single-package repository: 0 workspaces
- CLAUDE.md already present, left alone

## `docs_readme` — ok

- docs/README.md established

## `gate_proved` — unprovable

- ./bin/check at head: red, exit 1 (6.8s)
