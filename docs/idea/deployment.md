# Deployment

> established by the developerz.ai maintainer agent for the maintainers of this repository from what onboarding read and ran in this repo, then owned by
> its maintainers. Correct it in place; setup never overwrites a page that exists.

No production deployment infrastructure is committed to this repository. The managed vault's key service supports three modes: `fake-keys` (development and tests only, off in release image), `gcp::GcpKeyService` (Cloud KMS and Cloud Storage through bma-broker, workload identity federation), and external key services reached via credentials. The `bin/keysvc-smoke --fake` command runs the file-backed fake key service for development and tests.

No docker compose or production services are started at the repo root. `bin/stop` is `true` (no compose file). Development services are started with `bin/setup` which installs tooling and dependencies only.

CI (GitHub Actions) runs `bin/check` on every push and pull request.
