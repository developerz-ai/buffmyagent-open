---
name: release-sidecar
description: Prepare a release of the sidecar image, up to the tag a maintainer pushes, and verify it after. Only when a person asks for a release.
disable-model-invocation: true
---

`bins/README.md`, "Releasing the image", is the source. Only a repository admin can push the tag, and a tag never moves: you prepare and verify, a person tags.

1. Choose the commit: on `main`, with `ci` green on that commit (all three systems run there).
2. The version is `[workspace.package]` in `Cargo.toml`, one for every crate. A new one is a pull request of its own, with `Cargo.lock`. `bin/release-version sidecar-v<version>` refuses a tag that names another.
3. Say what changed since the last `sidecar-v*` tag (`git log --oneline <tag>..<commit>`; the first release has none, and its package starts private: `bins/README.md` says how to open it). Name each field the contract gained (`proto/sidecar.v1.openapi.json`): a sidecar refuses a message with a field it does not know, so this image goes out before the app that sends it, and is not rolled back behind it.
4. Build and smoke the image: `docker build -f Dockerfile.sidecar -t bma-sidecar:local . && bin/sidecar-smoke --image bma-sidecar:local`, or the `release-sidecar` workflow by hand on `main`, which publishes nothing there.
5. Hand over the exact commands with the full commit id, and stop: `git tag -a sidecar-v<version> -m 'sidecar <version>' <commit>`, `git push origin sidecar-v<version>`.
6. After the run: take the digest from its summary and run the `cosign verify` and `gh attestation verify` commands of `bins/README.md`. Report `image@sha256:…`. A consumer pins the digest, never the tag. When signing failed, re-run the failed jobs: they sign the same digest.
