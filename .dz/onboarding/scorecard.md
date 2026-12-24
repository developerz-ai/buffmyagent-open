# AI-first scorecard

> This card is the repository's own — established by the developerz.ai maintainer agent for the maintainers of this repository; each onboarding run rewrites the file whole, the latest run wins, and the same card is stored on the platform.

- Run: `run_c57b2399f4014bba98b2fe68ff12812c`
- Computed: 2026-12-24T00:28:41.655Z
- Proof: **proved** — every command ran green at head.
- Score: 11 of 15 items ok

## `policy` — ok

- .dz/maintainer/maintainer.yml already present, left alone
- .dz/maintainer/reviewer.md already present, left alone

## `brain` — ok

- CLAUDE.md already present, left alone

## `roster` — gap

- nothing recorded

## `skills` — ok

- .claude/skills already present, left alone

## `scripts` — ok

- bin/setup already present, left alone
- bin/dev already present, left alone
- bin/check already present, left alone
- bin/stop already present, left alone
- down: ./bin/stop (bin)
- ./bin/setup exited 0 at head (0.9s)

## `wiring` — ok

- .mcp.json already present, left alone

## `commands` — ok

- .claude/commands already present, left alone

## `access` — gap

- landed 2 of 11 asked: SENTRY_ACCESS_TOKEN, SENTRY_HOST
- still missing: BROKER_KEYS_AUDIENCE, BROKER_KEYS_BUCKET, BROKER_KEYS_IMPERSONATE, BROKER_KEYS_KEY, BROKER_KEYS_KEY_RING, BROKER_KEYS_LOCATION, BROKER_KEYS_OBJECT_PREFIX, BROKER_KEYS_PROJECT, BROKER_KEYS_TOKEN_FILE

## `layout` — gap

- migration to the house layout filed as tasks
- packages/bma-approval: 1 move(s) planned as one task
- packages/bma-broker: 1 move(s) planned as one task
- packages/bma-canon: 1 move(s) planned as one task
- packages/bma-capability: 1 move(s) planned as one task
- packages/bma-cli: 1 move(s) planned as one task
- packages/bma-control: 1 move(s) planned as one task
- …and 20 more

## `smoke_test` — gap

- nothing recorded

## `env_example` — ok

- .env.example established

## `agents_md` — ok

- AGENTS.md already present, left alone

## `per_workspace_brains` — ok

- single-package repository: 0 workspaces
- CLAUDE.md already present, left alone

## `docs_readme` — ok

- docs/README.md already present, left alone

## `gate_proved` — ok

- ./bin/check exited 0 at head (105.5s)
