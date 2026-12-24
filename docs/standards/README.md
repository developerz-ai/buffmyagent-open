# Standards

> established by the developerz.ai maintainer agent for the maintainers of this repository from what onboarding read and ran in this repo, then owned by
> its maintainers. Correct it in place; setup never overwrites a page that exists.

Format, one package at a time (`cargo fmt ... -- --check`) -> `bin/check`, and `tests/workspace_policy.rs::the_gate_formats_every_member_of_the_workspace`.
Clippy with `-D warnings`, no unwrap/expect/panic/print/dbg outside tests -> `cargo clippy --workspace --all-targets --locked -- -D warnings`, `clippy.toml`, workspace lints.
Dependency policy, no reqwest/openssl/native-tls/etc -> `cargo deny --workspace check` and `tests/workspace_policy.rs::no_crate_depends_on_reqwest_openssl_or_native_tls`.
No file under `crates/` over 300 lines -> `tests/workspace_policy.rs::no_file_under_crates_is_longer_than_300_lines`.
One README row per crate -> `tests/workspace_policy.rs::the_readme_has_one_row_per_crate`.
Workflow actions pinned by full commit id -> `tests/workspace_policy.rs::every_workflow_action_is_pinned_by_commit`.
No library `std::env`, no stray `clippy::disallowed_methods` allow, only bma-paths writes `.claude` -> text rules in `tests/workspace_policy.rs`.
Stable pinned toolchain and a workspace-wide deny -> `tests/workspace_policy.rs::the_gate_reads_the_whole_graph_on_a_stable_toolchain`.
Vectors and schemas hash-pinned -> `bin/vectors --check`.
Secret scan before publish -> `bin/secrets` via `.githooks/pre-push` and the CI `secrets` job.
Full gate, exit 75 means environment -> `bin/check`.
