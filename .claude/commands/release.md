---
description: Cut a release of developerz-ai/buffmyagent-open. Decide the version from what changed, write the notes, publish from CI, then install the published artifact and prove it works. Use for release, cut a release, publish, ship a version.
argument-hint: <the version or the scope of the release>
allowed-tools: Read, Write, Edit, Glob, Grep, Bash
---

# /release: cut a release of developerz-ai/buffmyagent-open

> Workflow command, established by the developerz.ai maintainer agent for the maintainers of this repository. Correct it in place;
> setup never overwrites a command that exists.

**Done means the artifact in the registry is the one you meant to ship, and a clean
install of it works.** Everything before that is preparation.

## Release

$ARGUMENTS

## Steps

1. Start from the default branch at a commit CI passed, and prove it here with
   `bin/check`, which is `cargo clippy --workspace -- -D warnings && cargo test --workspace && (cd 'tests/conformance/app' && bun test)`. Never release a commit CI has not passed.
2. Decide the bump from every change since the last tag, not from habit: a removed or
   changed public API is a major, a new capability a minor, fixes only a patch. Keep one
   source of truth for the version (the manifest or the tag) and derive the rest from it.
3. Write the notes for the user of the package, not its author: breaking changes first,
   each with its migration step, then features, then fixes, each linking its pull request.
   No internal hostnames, credentials or private links in public notes.
4. Publish from CI, triggered by the tag, with the registry's trusted publishing (OIDC)
   where it offers it, so no long-lived token sits in a secret. Build once, publish that
   artifact: never rebuild between the test and the publish. Sign or attest it where the
   registry supports provenance. No release workflow yet? Adding one is the change, as a
   pull request, never a publish from a laptop.
5. Verify: install it from the registry in a clean directory (or pull the image) and run
   a smoke check: import it, run its `--version`, start the image. Confirm the version,
   the files included and the size.
6. A release that shipped the wrong thing is fixed by a new patch release, never by
   overwriting a published version.
7. Report the version, where it was published, and the smoke command with its output.

## Standards

- [Shipping doctrine](https://github.com/developerz-ai/gold-standards-in-ai/blob/main/docs/workflow/shipping-doctrine.md): what done means before a version goes out.
- [AI-first CI/CD](https://github.com/developerz-ai/gold-standards-in-ai/blob/main/docs/developer-experience/ai-first-cicd.md): merge to publish with no human bottleneck.
