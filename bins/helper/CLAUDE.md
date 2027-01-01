# buffmyagent, the helper

The `buffmyagent` binary: environment, wiring, commands, the question before a wider right. The rules are in the root [CLAUDE.md](../../CLAUDE.md).

- The `buffmyagent` binary: reads the environment (`BMA_ORIGIN`, `BMA_CONFIG_DIR`, `BMA_STATE_DIR`, `BMA_DAEMON_SOCKET`, `BMA_LOG`, `PATH`, `LANG`) into `bma_cli::Env`, `bma_daemon::settings` and `bma_mcphost::configure`, links every capability crate, routes the run trampoline before anything else, logs to stderr through `SafeFields` (the daemon also to its local log files), runs the command: `run`, `status`, `stop-all`, `resume`, `doctor`, `logs`, `report`, `version`, `self-test`, `service`, `update`, `uninstall`, `enroll`, `fingerprint`, `unenroll`, `approvers`, `gates`, `local`, `egress`, `db`, `workspace`, `mcp`, `stdio` (runners on or off, `binary` directories, registries and pins approved at the machine, in the enrolment's `stdio.json`).
- A command that widens what the helper does (`stdio`, `gates set`, `gates strict off`, `approvers repair`, `local add`, `egress grants on`) shows what it writes and asks on the controlling terminal (`cmd/confirm.rs`): refused with no terminal, inside a helper run (`BMA_RUN_HANDLE`) and when the daemon says the asker is in a run's session (`am-i-in-a-run`), typed-ahead input flushed, no bypass flag.
- Where the socket is without `BMA_DAEMON_SOCKET`: `bma_daemon::ipc::default_socket`, told in [docs/daemon-socket.md](../../docs/daemon-socket.md).
- `resume` asks too, and the daemon refuses it from inside a run.
- What this does not stop (a same-user process with the key, a pseudo-terminal) is in the `confirm.rs` header.
- `tests/` drive the real binary against a fake cloud (`tests/support/`).
- `folders.rs`: the one place that says which folders a command works in. A command that acts on the installed helper is named in `service::acts_on_it` and goes by the service's definition, whatever the shell says.
- `installed.rs`: the program's own path, for the updates and for the service that runs it. Another way to start the daemon is a form of `run` (`cmd/run.rs`), and what it ends with is what the definitions under `install/` go by.
- A debug build alone reads `BMA_TEST_*`: a test's roots, tunnel and release channel.
