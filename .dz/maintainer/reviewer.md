# Reviewer instructions — developerz-ai/buffmyagent-open

> Read by the developerz.ai reviewer at EVERY review of this repository, from the base
> branch's tip (an edit steers reviews once it merges), as this repo's own layer of the reviewer's prompt — established by the developerz.ai maintainer agent for the maintainers of this repository.
> It refines the platform rules (a finding is cited or withheld)
> and never overrides them. Edit freely; keep it under 12,000 characters — past that it is cut.

## Stack

Rust + Cargo (.) + Bun + TypeScript (tests/conformance/app). The gate is `bin/check` (`cargo clippy --workspace -- -D warnings && cargo test --workspace && (cd 'tests/conformance/app' && bun test)`): a change that does not pass it is not proven, whatever its description says.

## Review conventions

- Hold every change to the conventions `CLAUDE.md` state: a finding that breaks one cites the file and its rule.

## Gates that matter

- `bin/check` is the one gate: a finding about a red gate cites the step that failed.

## Never flag

- Changes inside `Cargo.lock`: generated or vendored, never reviewed line by line.
