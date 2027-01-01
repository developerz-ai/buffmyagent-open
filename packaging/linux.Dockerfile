# The helper for Linux: one static binary on musl, which runs on every distribution. bin/release-build
# runs this; the release and bin/repro-check build with it, so what is compared is what is published.
#
# The image is pinned by digest and brings the toolchain and the C compiler: nothing is installed here,
# so the same commit gives the same bytes. To move it: `docker buildx imagetools inspect <tag>`, copy
# the index digest, and say why in the pull request. It moves together with rust-toolchain.toml.

ARG RUST_IMAGE=rust:1.100.0-alpine3.22@sha256:f8ddfd4b265d9a9e7fd7c36821af4a55771aee2ac3894294687a66c709319be9

FROM ${RUST_IMAGE} AS build
WORKDIR /src
# Never let rust-toolchain.toml download another toolchain.
ENV RUSTUP_TOOLCHAIN=1.100.0 CARGO_TERM_COLOR=never
ARG BMA_RELEASE_CHANNEL
ARG SOURCE_DATE_EPOCH
ARG CARGO_BUILD_JOBS
COPY . .
RUN export BMA_RELEASE_CHANNEL SOURCE_DATE_EPOCH; \
    [ -z "$CARGO_BUILD_JOBS" ] || export CARGO_BUILD_JOBS; \
    cargo build --release --locked -p bma-helper \
 && cp target/release/buffmyagent /buffmyagent

FROM scratch
COPY --from=build /buffmyagent /buffmyagent
