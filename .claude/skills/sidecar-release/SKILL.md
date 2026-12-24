---
description: Cuts and verifies a signed cloud sidecar image release from a commit already on main. Use for sidecar, release, tag, sidecar-v, GHCR, cosign, SLSA, distroless.
applies: [rust]
---

> House skill — established by the developerz.ai maintainer agent for the maintainers of this repository from this repo's own evidence, then owned by its maintainers. Correct it in place; setup never overwrites a skill that exists.

1. Confirm the change is on main with `bin/check` green; `ci` and `public-repo-scan` are required statuses (`.github/workflows/ci.yml`).
2. Push a tag on that commit: `git tag -a sidecar-vX.Y.Z -m 'sidecar X.Y.Z' <commit on main> && git push origin sidecar-vX.Y.Z`. Only admins may create sidecar-v* tags and nobody may move or delete one.
3. `.github/workflows/release-sidecar.yml` builds `Dockerfile.sidecar` for linux/amd64, runs `bin/sidecar-smoke`, then pushes to `ghcr.io/developerz-ai/bma-sidecar` with tags X.Y.Z and the full commit id. No latest; an existing tag is never overwritten.
4. The workflow signs the digest with cosign keyless and attaches SLSA provenance; take the digest from the run summary, not a tag.
5. Consumers pin the digest and verify with `cosign verify` and `gh attestation verify` exactly as written in `bins/README.md`.
6. Once, after the first release: make the GHCR package public and confirm this repo is listed under Manage Actions access.
